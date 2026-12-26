"""androguard 驱动的 AnalysisContext 实现。

★ 接口契约：androguard 的 import 只允许出现在本文件。
分析器一律通过 AnalysisContext 协议访问数据，禁止直接依赖 androguard。

懒解析：DEX / 证书等昂贵操作按需触发并缓存。
"""

from __future__ import annotations

import array
import hashlib
import io
import logging
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
import weakref
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, NoReturn, cast

from fxapk.core.redact import safe_exception_diagnostic, safe_exception_text
from fxapk.core import proctree, tools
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
# Android 包名形态：≥2 段、每段以字母/下划线起、只含 [A-Za-z0-9_]（用于识别 androguard 的畸形输出）。
_PKG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")


def _looks_like_package(s: str) -> bool:
    """是否像合法 Android 包名（畸形/为空/含怪字符 → False）。"""
    return bool(s) and len(s) <= 255 and bool(_PKG_RE.match(s))


def _parse_aapt_package(stdout: str) -> str:
    """从 ``aapt/aapt2 dump badging`` 输出解析 ``package: name='...'``；解不出 → ""。"""
    m = re.search(r"package:\s*name='([^']*)'", stdout or "")
    return m.group(1).strip() if m else ""


# 二进制 AXML 结构常量（用于绕开 androguard 直读字符串池）。
_AXML_TYPE = 0x0003  # RES_XML_TYPE（文件头）
_RES_STRING_POOL = 0x0001  # RES_STRING_POOL_TYPE
_RES_XML_START_ELEMENT = 0x0102  # RES_XML_START_ELEMENT_TYPE
_UTF8_FLAG = 0x100  # 字符串池 flags：UTF-8 编码位


def _read_axml_member(archive: zipfile.ZipFile) -> bytes | bytearray:
    """Read the entire fallback manifest into one bounded, indexable buffer."""
    info = archive.getinfo("AndroidManifest.xml")
    expected = info.file_size
    limit = min(_MAX_DECOMPRESSED_FILE_BYTES, _MAX_MANIFEST_XML_BYTES)
    if expected > limit:
        logger.warning(
            "AndroidManifest.xml 声明解压 %d 字节超 %d 上限（疑 zip 炸弹），放弃兜底直读",
            expected, limit,
        )
        return b""
    if expected <= 0:
        return b""
    # BZIP2/LZMA 解压时不限制单次产出，不能保证分块读的内存上限。
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        logger.warning("AndroidManifest.xml 压缩方式 %d 不支持有界直读，放弃兜底", info.compress_type)
        return b""

    # 读到 EOF 且通过 ZIP 的 CRC 校验后才解析，不能因已读到包名而采用前缀。
    with archive.open(info) as stream:
        first = stream.read(min(65536, expected + 1))
        if not first or len(first) > expected:
            return b""
        if len(first) == expected:
            return first if not stream.read(1) else b""

        # 超出单块时只分配一次已过双重上限的缓冲，避免保留所有分块再拼接。
        data = bytearray(expected)
        pos = len(first)
        view = memoryview(data)
        view[:pos] = first
        del first
        while pos < expected:
            chunk = stream.read(min(65536, expected - pos))
            if not chunk or len(chunk) > expected - pos:
                return b""
            view[pos:pos + len(chunk)] = chunk
            pos += len(chunk)
            del chunk
        return data if not stream.read(1) else b""


def _axml_package_from_bytes(raw: bytes | bytearray) -> str:
    """容错：直接从二进制 AndroidManifest.xml 读 ``<manifest package=...>``，不经 androguard/lxml。

    用途：清单投毒（把元素/属性命名空间或属性值的字符串引用构造成非法/越界）会让 androguard
    解析出空包名，但 ``package`` 字符串本身仍在字符串池里。本函数按 AXML 二进制结构直读、
    容错跳过畸形项，恢复真实包名；只返回形如合法包名的值（``_looks_like_package``）。

    任何异常/越界/未命中 → 返回 ``""``（绝不抛、绝不臆造）。
    """
    try:
        data = raw
        n = len(data)
        if n < 8 or struct.unpack_from("<H", data, 0)[0] != _AXML_TYPE:
            return ""

        def u16(o: int) -> int:
            return struct.unpack_from("<H", data, o)[0]

        def u32(o: int) -> int:
            return struct.unpack_from("<I", data, o)[0]

        # 字符串池 chunk 紧跟 8 字节文件头。
        sp = 8
        if sp + 28 > n or u16(sp) != _RES_STRING_POOL:
            return ""
        sp_size = u32(sp + 4)
        str_count = u32(sp + 8)
        utf8 = bool(u32(sp + 16) & _UTF8_FLAG)
        strings_start = u32(sp + 20)
        if not (0 < str_count <= 1_000_000):
            return ""
        offs_base = sp + 28
        data_base = sp + strings_start
        if offs_base + 4 * str_count > n:
            return ""

        def get_str(i: int) -> str:
            if not (0 <= i < str_count):
                return ""
            p = data_base + u32(offs_base + 4 * i)
            if not (0 <= p < n):
                return ""
            if utf8:
                q = p + 1
                if data[p] & 0x80:  # 字符数 varint 占 2 字节
                    q += 1
                b = data[q]
                q += 1
                if b & 0x80:  # 字节数 varint 占 2 字节
                    b = ((b & 0x7F) << 8) | data[q]
                    q += 1
                return data[q:q + b].decode("utf-8", "ignore")
            length = u16(p)
            q = p + 2
            if length & 0x8000:  # 字符数占 2 个 u16
                length = ((length & 0x7FFF) << 16) | u16(q)
                q += 2
            return data[q:q + length * 2].decode("utf-16-le", "ignore")

        # 跳过字符串池，遍历后续 chunk 找 <manifest> START_ELEMENT，取其 package 属性。
        pos = sp + sp_size
        guard = 0
        while pos + 16 <= n and guard < 100_000:
            guard += 1
            ctype = u16(pos)
            csize = u32(pos + 4)
            if ctype == 0x0180:  # RES_XML_RESOURCE_MAP_TYPE
                # AOSP XmlFlattener::Flatten: one map just after the pool,
                # ResChunk_header + uint32_t IDs, not a 16-byte XML node.
                if (pos != sp + sp_size or pos % 4 or u16(pos + 2) != 8
                        or not 8 <= csize <= n - pos or (csize - 8) % 4
                        or (csize - 8) // 4 > str_count):
                    return ""
            elif csize < 16:
                break
            if ctype == _RES_XML_START_ELEMENT and get_str(u32(pos + 20)) == "manifest":
                attr_start = u16(pos + 24)
                attr_count = u16(pos + 28)
                base = pos + 16 + attr_start
                for a in range(min(attr_count, 512)):
                    ap = base + a * 20
                    if ap + 20 > n:
                        break
                    if get_str(u32(ap + 4)) != "package":
                        continue
                    # 优先 rawValue（字符串索引）；投毒把 typedValue.data 打成 0xFFFFFFFF 时它仍有效。
                    val = (get_str(u32(ap + 8)) or get_str(u32(ap + 16))).strip()
                    return val if _looks_like_package(val) else ""
                return ""  # 命中 manifest 但无合法 package
            pos += csize
        return ""
    except Exception:  # noqa: BLE001 - 容错直读：任何异常都退回 ""，绝不影响主流程
        logger.debug("AXML 字符串池直读包名失败（忽略）", exc_info=True)
        return ""


def _decide_manifest_package(
    andro: str, aapt: str | None, apk_valid: bool, axml: str = ""
) -> tuple[str, str | None]:
    """据 androguard / aapt / AXML 字符串池三来源交叉校验包名，返回 (权威包名, 异常描述 or None)。

    ``aapt is None`` = aapt 不可用（无第二意见）；``aapt == ""`` = aapt 跑了但没解出。
    ``axml`` = 直接从二进制 AndroidManifest 字符串池容错直读的包名（不经 androguard），仅在
    androguard 畸形/为空且无 aapt 权威值时作最后兜底（治元素/属性命名空间或字符串引用投毒——
    androguard 静默失败、aapt 又不可用的场景）。
    权威取值优先与 Android 安装/运行时一致的 aapt：androguard 畸形/为空、或与 aapt 不一致 → 采信 aapt。
    绝不臆造：``axml`` 是对清单原始字节的真实读取（非构造），且仅在须恢复且形如合法包名时采用，同时发异常信号。
    """
    andro = (andro or "").strip()
    aapt_s = (aapt or "").strip()
    axml_s = (axml or "").strip()
    andro_ok = _looks_like_package(andro)
    if aapt is not None and aapt_s:  # 有第二意见
        if andro and aapt_s != andro:
            return aapt_s, (
                f"androguard 解析包名={andro!r}、aapt={aapt_s!r} 不一致——疑清单投毒；"
                "已采信 aapt（与安装/运行时一致）"
            )
        if not andro_ok and _looks_like_package(aapt_s):
            return aapt_s, (
                f"androguard 未解出合法包名（得 {andro!r}），aapt 得 {aapt_s!r}——"
                "疑清单解析被投毒破坏；已采信 aapt"
            )
        return andro or aapt_s, None
    # 无 aapt 第二意见（aapt 不可用，或跑了没解出）。
    if apk_valid and not andro_ok:
        # androguard 畸形/空但 APK 结构有效 → 疑清单投毒。用 AXML 字符串池容错直读兜底。
        if _looks_like_package(axml_s):
            return axml_s, (
                f"androguard 未解出合法包名（得 {andro!r}），已由 AndroidManifest 字符串池容错直读"
                f"回退为包名={axml_s!r}——疑清单投毒（元素/属性命名空间或字符串引用被构造破坏），"
                "已按容错解析恢复，请人工核实"
            )
        return andro, (
            f"androguard 解析包名={andro!r} 畸形/为空，而 APK 结构有效——"
            "清单解析可能不可靠（疑清单投毒）；无 aapt 交叉校验，请人工核实"
        )
    return andro, None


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
    global _HIDDENAPI_FLAGS_RELAXED
    if _HIDDENAPI_FLAGS_RELAXED:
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
                _HIDDENAPI_UNKNOWN_FLAG_EVENTS.append(f"{_label}={value}")
                # 造伪成员保留原值：调用方拿到的仍是个 int，语义"未知档位"如实体现在名字里。
                pseudo = int.__new__(cls, value)
                pseudo._name_ = f"UNKNOWN_{value}"
                pseudo._value_ = value
                return pseudo

            enum_cls._missing_ = classmethod(_missing_)
        _HIDDENAPI_FLAGS_RELAXED = True
    except Exception:  # noqa: BLE001 - 兼容垫失败不得影响主流程（大不了回到成批拒载）
        logger.debug("放宽 androguard hidden-api flag 校验失败（忽略）", exc_info=True)


def hiddenapi_flags_snapshot() -> int:
    """返回放行事件游标，用作“本样本从哪里开始”的基线。"""
    return len(_HIDDENAPI_UNKNOWN_FLAG_EVENTS)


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
    waved = set(_HIDDENAPI_UNKNOWN_FLAG_EVENTS[start:])
    return {
        "applied": _HIDDENAPI_FLAGS_RELAXED,
        "unknown_flags": sorted(waved),
    }


# 合法 NCName：首字符字母/下划线，其余字母/数字/下划线/'-'/'.'（不含冒号）。
_NCNAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")


@lru_cache(maxsize=512)
def _uri_lxml_ok(uri: str) -> bool:
    """该 uri 能否作为 namespace URI 被 lxml ``etree.Element`` 接受（以 lxml 实判为准）。

    不用手搓字符黑名单：lxml 拒收的字符集远比直觉广——除空白/C0-C1 控制符/NUL 外，还含
    ``< > | ^ [ ] { } ` "`` 等可见 ASCII 及全部非 ASCII（0xA0-0xFF）。黑名单必有漏网，加固壳
    换个投毒字符即可绕过、让构造再次抛 'Invalid namespace URI'。直接问 lxml 最稳，对任意投毒
    变体都满足"净化结果必被 lxml 接受"的后置条件。按 uri 串 memoize（get_xml_obj 对每个
    START_TAG 都读一次 nsmap，避免重复探测）。空串 '' 合法（保留）。
    """
    if not uri:
        return True  # 空 URI 对 lxml 合法，快路返回（兼具防版本差异）
    try:
        import lxml.etree as etree  # type: ignore[reportMissingModuleSource]

        etree.Element("_p", nsmap={"_p": uri})  # type: ignore[reportUnknownMemberType]
    except ValueError:
        return False
    except Exception:  # noqa: BLE001 - lxml 缺失/异常不阻塞解析，保守保留（绝不误丢合法项）
        logger.debug("lxml namespace URI 校验异常，保守保留：%r", uri, exc_info=True)
        return True
    return True


def _sanitize_nsmap(raw: dict[str | None, str]) -> dict[str | None, str]:
    """净化 AXML 的 {prefix: uri} 命名空间映射，使其能被 lxml ``etree.Element`` 接受。

    背景：加固壳在二进制 AndroidManifest 注入【非法 namespace URI / 前缀】（反分析投毒）。
    androguard 在 APK() 构造期把 manifest 转 lxml，``etree.Element(tag, nsmap=...)`` 对非法
    URI/前缀抛 ValueError，而 androguard 只救 'Invalid namespace prefix'，坏 URI 落 else:
    raise → 整个 APK() 构造崩 → fxapk fail-fast、静态阶段全死。apktool 的宽容 AXML 解码器
    则跳过非法项继续出包名/资源。本函数对齐 apktool：丢坏项、留好项、空前缀降级为默认 ns，
    让 lxml 不再抛、manifest 降级可解。

    逐项 {prefix: uri} 规则（顺序固定，保证幂等）：
      1. URI 被 lxml 拒收（含空白/控制符/NUL/`< > | ^` 等可见 ASCII 及非 ASCII，见
         :func:`_uri_lxml_ok`）→ 整对丢弃（投毒 URI 无法安全救回；据下游分析，android: 属性
         走属性自带 URI(getAttributeNamespace)，与 nsmap 无关，丢弃不会让组件/exported 解析
         读空）。空串 URI '' 合法，保留。
      2. 前缀规整：None 保留；'' → None（空前缀=默认命名空间，不丢、不留 ''）；
         非法 NCName（含 '<!--'/空格/冒号/数字开头）→ 整对丢弃（无法安全规整）；合法则原样留。
      3. 规整后若出现重复 key（如多个空前缀都→None），保留首个、丢后续。
      4. 返回新 dict，绝不原地改 raw（纯函数，便于单测）。

    Args:
        raw: 原始 {prefix: uri} 映射；prefix 可能为 None/''/非法 NCName，uri 可能被投毒。

    Returns:
        净化后的新 dict，可安全传给 ``etree.Element(nsmap=...)``。
    """
    out: dict[str | None, str] = {}
    for prefix, uri in raw.items():
        # 1) URI 坏（以 lxml 实判为准）→ 整对丢弃（空串 '' 合法，lxml 接受）。
        if uri is not None and not _uri_lxml_ok(uri):
            continue
        # 2) 前缀规整。
        key: str | None
        if prefix is None or prefix == "":
            key = None  # 空前缀 = 默认命名空间
        elif _NCNAME_RE.match(prefix) is not None:
            key = prefix
        else:
            continue  # 非法 NCName，无法安全规整 → 丢弃
        # 3) 去重：保留首个出现的 key。
        if key in out:
            continue
        out[key] = uri
    return out


_AXML_NSMAP_PATCHED = False


def _install_axml_nsmap_shim() -> None:
    """幂等 monkeypatch androguard AXML 命名空间处理，使其返回净化映射。

    把原 property 取到的 {prefix: uri} 过 :func:`_sanitize_nsmap` 后再返回，让被加固壳投毒
    的非法 namespace URI/前缀在抵达 ``etree.Element`` 前被剔除；同时把坏 namespace URI 从
    tag / attribute name 的 ``{uri}name`` 拼接路径上剔除，避免 APK() 构造期崩溃。

    幂等：用模块级标记 ``_AXML_NSMAP_PATCHED`` 防重复包裹（否则多次 load_apk 会把 property
    层层套娃）。安装失败时 ``logging.exception`` 如实记录后回退原行为（不 swallow、不裸 pass）。
    androguard 的 import 只允许出现在本文件。
    """
    global _AXML_NSMAP_PATCHED
    if _AXML_NSMAP_PATCHED:
        return
    try:
        from androguard.core.axml import AXMLParser, AXMLPrinter

        original = AXMLParser.nsmap
        if not isinstance(original, property):
            logger.warning("AXMLParser.nsmap 非 property（androguard 版本变化？），跳过 shim")
            return
        original_fget = original.fget
        if original_fget is None:
            logger.warning("AXMLParser.nsmap property 无 getter，跳过 shim")
            return

        def _sanitized_nsmap(self: Any) -> dict[str | None, str]:
            return _sanitize_nsmap(original_fget(self))

        AXMLParser.nsmap = property(_sanitized_nsmap)  # type: ignore  # noqa: PGH003 - property 无 setter，monkeypatch 替换

        original_print_namespace = AXMLPrinter._print_namespace

        def _sanitized_print_namespace(self: Any, uri: str) -> str:
            if uri and not _uri_lxml_ok(str(uri)):
                return ""
            return original_print_namespace(self, uri)

        AXMLPrinter._print_namespace = _sanitized_print_namespace  # type: ignore[method-assign]
        _AXML_NSMAP_PATCHED = True
    except Exception:  # noqa: BLE001 - 装 shim 失败要如实记录后回退原行为，不阻塞加载
        logger.exception("安装 AXML nsmap 净化 shim 失败，回退原行为（坏命名空间可能仍致解析失败）")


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


class ZipEntryTooLargeError(RuntimeError):
    """apkInspector 实际解压产出超过单条目硬上限。"""

    entry: str | None
    limit: int

    def __init__(
        self, entry: str | None, limit: int, *, resource_budget: bool = False, member_cap: bool = False,
    ) -> None:
        self.entry = entry
        self.limit = limit
        self.resource_budget = resource_budget
        # True: an opt-in caller's per-member cap (read_file_bounded) stopped the decode.
        self.member_cap = member_cap
        display_entry = entry if entry is not None else "<未知条目>"
        super().__init__(f"疑 zip 炸弹：条目 {display_entry} 实际解压产出超 {limit} 字节上限")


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


@dataclass
class _AnalyzerResourceBudget:
    """One analyzer's logical reads and equivalent decode work, not one worker's.

    Reused bytes still count as reads. For cached content we replay the known
    decode cost so prefetch or earlier analyzers cannot change availability.
    Physical work is separately metered by the decoder, including discarded
    output and fallback attempts.
    """

    logical_bytes: int = 0
    decode_bytes: int = 0

    @property
    def exhausted(self) -> bool:
        return max(self.logical_bytes, self.decode_bytes) >= _OTHER_TOTAL_LIMIT_BYTES

    def admit(self, data: bytes | None, decoded: int, *, denied: bool = False) -> bool:
        count = 0 if data is None else len(data)
        if (denied or self.logical_bytes + count > _OTHER_TOTAL_LIMIT_BYTES
                or self.decode_bytes + max(count, decoded) > _OTHER_TOTAL_LIMIT_BYTES):
            self.decode_bytes = _OTHER_TOTAL_LIMIT_BYTES
            return False
        self.logical_bytes += count
        self.decode_bytes += max(count, decoded)
        return True


_ANALYZER_RESOURCE_BUDGET: ContextVar[_AnalyzerResourceBudget | None] = ContextVar(
    "analyzer_resource_budget", default=None,
)


@contextmanager
def _analyzer_file_read_scope() -> Iterator[None]:
    token = _ANALYZER_RESOURCE_BUDGET.set(_AnalyzerResourceBudget())
    try:
        yield
    finally:
        _ANALYZER_RESOURCE_BUDGET.reset(token)


def _active_resource_budget(path: str) -> _AnalyzerResourceBudget | None:
    # Main DEX uses a separate compatibility and size policy.
    return None if _is_dex_entry_name(path) else _ANALYZER_RESOURCE_BUDGET.get()


@dataclass
class _MemberReadCap:
    """Opt-in per-member decode cap set by ``_read_member_bounded``; ``hit`` marks it tripped.

    ``used`` accumulates decoded output across every attempt for this member (including
    failed attempts before a fallback), so a fallback never regains the full ``limit``.
    """

    limit: int
    hit: bool = False
    used: int = 0


_MEMBER_READ_CAP: ContextVar[_MemberReadCap | None] = ContextVar("member_read_cap", default=None)


def _read_member_bounded(
    ctx: Any, path: str, max_bytes: int, declared: int | None, known: bytes | None,
    known_extra: int = 0, known_failure: tuple[str, int] | None = None, failed_work: int = 0,
) -> tuple[bytes | None, str | None]:
    """Shared ``read_file_bounded``: gate the original declaration and known bytes, then
    decode through ``ctx.read_file`` with the inflate output capped at ``max_bytes``.

    ``known_extra`` is the measured decode work beyond ``len(known)`` (failed attempts
    before a fallback), so a cache hit costs what the cold capped decode would have.
    ``known_failure`` is a ``(reason, cap)`` receipt from an earlier capped capture of
    the same member; it answers any request whose cap it covers. Replayed non-cap receipts
    are recorded on the ledger exactly as the cold ``ctx.read_file`` failure would be.
    ``failed_work`` is the measured decode work of a cached failed read: above a smaller
    cap the cold capped decode would have tripped, so it answers ``actual_over_cap``.

    Cap denials are analyzer-local: never cached and never written to the ledger, so other
    analyzers still see the member and real ledger reasons are returned unchanged.
    """
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    if type(declared) is not int or declared < 0:
        return None, "missing_declaration"
    if declared > max_bytes:
        return None, "declared_over_cap"
    if known is not None and len(known) + max(0, known_extra) > max_bytes:
        return None, "actual_over_cap"
    if known is None and failed_work > max_bytes:
        return None, "actual_over_cap"
    if known is None and known_failure is not None:
        reason, captured_cap = known_failure
        if reason != "actual_over_cap":
            ledger = ctx.file_read_ledger
            ledger.request(path)
            ledger.record_failure(path, reason)
            return None, reason
        if max_bytes <= captured_cap:
            return None, reason
    cell = _MemberReadCap(max_bytes)
    token = _MEMBER_READ_CAP.set(cell)
    try:
        data = ctx.read_file(path)
    finally:
        _MEMBER_READ_CAP.reset(token)
    if cell.hit or (data is not None and len(data) > max_bytes):
        return None, "actual_over_cap"
    if data is None:
        return None, ctx.file_read_ledger.failure_for(path) or "unavailable_context"
    return data, None


@dataclass
class _DecodingWork:
    bytes_used: int = 0


@contextmanager
def _measure_other_decoding(start: int) -> Iterator[_DecodingWork]:
    """Bound a raw read at the remaining allowance and measure its actual work."""
    work = _DecodingWork()
    token = _other_extract_total_bytes.set(start)
    try:
        yield work
    finally:
        work.bytes_used = max(0, (_other_extract_total_bytes.get() or 0) - start)
        _other_extract_total_bytes.reset(token)


def _bounded_extract_file_based_on_header_info(
    apk_file: BinaryIO,
    local_header_info: Mapping[str, Any],
    central_directory_info: Mapping[str, Any],
) -> tuple[bytes, str]:
    """按 apkInspector 原分支提取条目，但按实际解压产出施加单文件硬上限。"""

    raw_entry = central_directory_info.get("filename")
    entry = raw_entry if isinstance(raw_entry, str) else None
    is_dex = entry is not None and _is_dex_entry_name(entry)

    def _attempt_cap() -> tuple[int, bool]:
        # The fallback is a new decoding attempt, not another chance to spend
        # the original remaining allowance. Returns (cap, bound_by_member_cap).
        charged = None if is_dex else _other_extract_total_bytes.get()
        if charged is None:
            cap = _MAX_DECOMPRESSED_FILE_BYTES
        else:
            remaining = _OTHER_TOTAL_LIMIT_BYTES - charged
            if remaining <= 0:
                raise ZipEntryTooLargeError(entry, _OTHER_TOTAL_LIMIT_BYTES, resource_budget=True)
            cap = min(_MAX_DECOMPRESSED_FILE_BYTES, remaining)
        member = None if is_dex else _MEMBER_READ_CAP.get()
        if member is None:
            return cap, False
        # Opt-in budget is per member, not per attempt: prior decoded work is spent.
        member_left = max(0, member.limit - member.used)
        return (member_left, True) if member_left <= cap else (cap, False)

    def _charge_other_total(nbytes: int) -> None:
        """非 DEX 条目按实际解压产出计入跨条目总预算；超限抛 ZipEntryTooLargeError。

        只在 ``_other_extract_total_bytes`` 作用域内生效（None → 不聚合，与 DEX 计数器
        同口径）；DEX 条目走自己的 ``_dex_extract_total_bytes``，此处跳过。
        """
        if is_dex:
            return
        member = _MEMBER_READ_CAP.get()
        if member is not None:
            member.used += nbytes
        current = _other_extract_total_bytes.get()
        if current is None:
            return
        actual_total = current + nbytes
        _other_extract_total_bytes.set(actual_total)
        if actual_total > _OTHER_TOTAL_LIMIT_BYTES:
            logger.warning(
                "apkInspector 有界解压拒绝（聚合）：非 DEX 条目实际解压累计 %d 字节 > %d 上限（末条 %s）",
                actual_total,
                _OTHER_TOTAL_LIMIT_BYTES,
                entry if entry is not None else "<未知条目>",
            )
            raise ZipEntryTooLargeError(entry, _OTHER_TOTAL_LIMIT_BYTES, resource_budget=True)

    def _raise_too_large(indicator: str, cap: int, member_bound: bool) -> NoReturn:
        logger.warning(
            "apkInspector 有界解压拒绝（疑 zip 炸弹）：条目 %s 实际产出超 %d 字节上限（%s）",
            entry if entry is not None else "<未知条目>",
            cap,
            indicator,
        )
        member = None if is_dex else _MEMBER_READ_CAP.get()
        if member is not None and member_bound:
            member.hit = True
            raise ZipEntryTooLargeError(entry, member.limit, member_cap=True)
        raise ZipEntryTooLargeError(entry, cap)

    def _bounded_read(size: int, indicator: str) -> bytes:
        # ZIP 头字段正常为无符号整数。若异常调用者传入负数，也不能让 read(-1)
        # 退化为无界读取；改为最多探测 cap + 1 字节。
        cap, member_bound = _attempt_cap()
        read_size = cap + 1 if size < 0 else min(size, cap + 1)
        data = apk_file.read(read_size)
        _charge_other_total(len(data))
        if len(data) > cap:
            _raise_too_large(indicator, cap, member_bound)
        return data

    def _bounded_inflate(
        compressed_size: int,
        indicator: str,
        *,
        require_pure: bool,
    ) -> bytes:
        """从 apk_file 当前位置分块读取至多 compressed_size 字节喂 decompressobj，产出封顶。

        压缩输入不再一次性物化：原函数 ``read(compressed_size)`` 会把伪造的巨大
        compressed_size 一口气读到 EOF（≤ 整个 APK 的一份拷贝）；现在每次只读
        ``_INFLATE_CHUNK_BYTES``，瞬时额外内存 ≤ 块大小 + 产出上限。流语义与
        ``zlib.decompress(whole, -15)`` 一致：短读（EOF）照原样、尾随垃圾忽略、
        不完整流抛 ``zlib.error``。
        """
        cap, member_bound = _attempt_cap()
        c_obj = zlib.decompressobj(-15)
        output = bytearray()
        # 负值按原 read(-1) 语义读到 EOF；ZIP 头字段正常为无符号整数。
        left: int | None = None if compressed_size < 0 else compressed_size
        pending = b""

        while True:
            if not pending:
                want = _INFLATE_CHUNK_BYTES if left is None else min(left, _INFLATE_CHUNK_BYTES)
                if want <= 0:
                    break
                pending = apk_file.read(want)
                if not pending:
                    break  # EOF：与原函数 read(compressed_size) 的短读一致
                if left is not None:
                    left -= len(pending)
            remaining = cap + 1 - len(output)
            if remaining <= 0:
                _raise_too_large(indicator, cap, member_bound)
            decoded = c_obj.decompress(pending, remaining)
            # Charge every returned chunk before any later read or decode can
            # fail, so an attempted fallback only receives the remaining budget.
            _charge_other_total(len(decoded))
            output.extend(decoded)
            del decoded
            if len(output) > cap:
                _raise_too_large(indicator, cap, member_bound)
            pending = c_obj.unconsumed_tail
            if c_obj.eof:
                break

        # decompressobj 对截断流可能只留下 eof=False 而不主动抛错；
        # zlib.decompress 对同类输入会抛 zlib.error，因此在这里显式对齐。
        # ★不调 flush：受 max_length 截断的输出必伴随 unconsumed_tail、已在循环里继续处理，
        #   到 eof（Z_STREAM_END）时 inflate 没有滞留输出；而 ``Decompress.flush(length)`` 的参数
        #   是**初始缓冲区大小**不是上限——传 ``cap + 1 - len(output)`` 会让小文件也申请 ~500MiB
        #   临时缓冲（codex 第三轮复审 P1；tracemalloc 实测 flush(500MiB) 峰值 500MiB）。
        #   ``decompress(data, max_length)`` 则按需分块增长、不按 max_length 预分配
        #   （CPython 3.11.15 / 3.12.10 实测 max_length=500MiB 峰值 0.1MiB），故 max_length 无须再切块。
        # ★已产出的字节无论后续成功/失败都计入聚合预算（真实解压工作不白做）。
        if not c_obj.eof:
            raise zlib.error("Error -5 while decompressing data: incomplete or truncated stream")

        # 普通 DEFLATED 与 zlib.decompress 一致，忽略 unused_data。篡改分支
        # 则保留原 apkInspector 的“必须是纯 deflate 流”判定：原函数把 compressed_size
        # 范围内、deflate 流结束后仍存在的字节都算进 unused_data——流式读法下这些字节
        # 可能尚未被读出（left > 0），须探测一个字节判定「文件里确实还有」。
        if require_pure:
            trailing = bool(c_obj.unused_data or c_obj.unconsumed_tail)
            if not trailing and (left is None or left > 0):
                trailing = bool(apk_file.read(1))
            if trailing:
                raise ValueError("Invalid or non-pure deflate")

        return bytes(output)

    filename_length = int(local_header_info["file_name_length"])
    if (
        int(local_header_info["compressed_size"]) == 0
        or int(local_header_info["uncompressed_size"]) == 0
    ):
        compressed_size = int(central_directory_info["compressed_size"])
        uncompressed_size = int(central_directory_info["uncompressed_size"])
    else:
        compressed_size = int(local_header_info["compressed_size"])
        uncompressed_size = int(local_header_info["uncompressed_size"])

    extra_field_length = int(local_header_info["extra_field_length"])
    compression_method = int(local_header_info["compression_method"])

    # Skip the offset + local header to reach the compressed data
    local_header_size = 30
    offset = int(central_directory_info["relative_offset_of_local_file_header"])
    apk_file.seek(offset + local_header_size + filename_length + extra_field_length)

    if compression_method == 0:  # Stored (no compression)
        uncompressed_data = _bounded_read(uncompressed_size, "STORED")
        extracted_data = uncompressed_data
        indicator = "STORED"
    elif compression_method == 8:
        # -15 for windows size due to raw stream with no header or trailer；压缩输入分块流式读
        extracted_data = _bounded_inflate(
            compressed_size,
            "DEFLATED",
            require_pure=False,
        )
        indicator = "DEFLATED"
    elif compressed_size == uncompressed_size:
        compressed_data = _bounded_read(
            uncompressed_size,
            "STORED_TAMPERED",
        )
        extracted_data = compressed_data
        indicator = "STORED_TAMPERED"
    else:
        cur_loc = apk_file.tell()
        try:
            extracted_data = _bounded_inflate(
                compressed_size,
                "DEFLATED_TAMPERED",
                require_pure=True,
            )
            indicator = "DEFLATED_TAMPERED"
        except ZipEntryTooLargeError:
            # 实际解压已确认越界，不能再把同一数据按 STORED 回退读取。
            raise
        except Exception as exc:  # noqa: BLE001 - 与 apkInspector 原回退口径一致
            logger.debug("%s", safe_exception_diagnostic(exc))
            apk_file.seek(cur_loc)
            compressed_data = _bounded_read(
                uncompressed_size,
                "STORED_TAMPERED",
            )
            extracted_data = compressed_data
            indicator = "STORED_TAMPERED"

    if is_dex:
        previous_total = _dex_extract_total_bytes.get()
        if previous_total is not None:
            # Level 2.5：对 classes*.dex 的实际解压产出跨条目累计。声明可低报骗过
            # Level 1，但每条真实膨胀都会计入这里；单条不超限、总量超限仍拒绝。
            actual_total = previous_total + len(extracted_data)
            _dex_extract_total_bytes.set(actual_total)
        else:
            actual_total = None
        if actual_total is not None and actual_total > _DEX_TOTAL_LIMIT_BYTES:
            logger.warning(
                "apkInspector 有界解压拒绝（聚合）：classes*.dex 实际解压累计 %d 字节 > %d 上限（末条 %s）",
                actual_total, _DEX_TOTAL_LIMIT_BYTES, entry,
            )
            raise ZipEntryTooLargeError(entry, _DEX_TOTAL_LIMIT_BYTES)
    return extracted_data, indicator


def _install_bounded_zip_extract_shim() -> None:
    """幂等安装 apkInspector 实际解压产出上限。

    现有 Level 1 闸信任 ZIP 中央目录声明的解压后大小，能快速拒绝明显超限条目，
    但无法约束 apkInspector 根据 local header 读取后由 DEFLATE 实际产生的字节数。
    本 Level 2 闸直接按实际产出封顶，阻止伪造声明大小的 zip 炸弹在内存中膨胀。

    apkInspector.headers 按名导入了解压函数，因此同时替换 headers 与 extract
    模块中的名字。安装失败时记录异常并恢复原行为，不阻塞 APK 加载。
    """
    global _ZIP_EXTRACT_PATCHED

    if _ZIP_EXTRACT_PATCHED:
        return

    try:
        import apkInspector.extract as _x
        import apkInspector.headers as _h

        original_headers_extract = _h.extract_file_based_on_header_info
        original_extract_extract = _x.extract_file_based_on_header_info

        try:
            _h.extract_file_based_on_header_info = _bounded_extract_file_based_on_header_info
            _x.extract_file_based_on_header_info = _bounded_extract_file_based_on_header_info
        except Exception:
            # 防止只替换成功一个模块时留下半安装状态。
            _h.extract_file_based_on_header_info = original_headers_extract
            _x.extract_file_based_on_header_info = original_extract_extract
            raise

        _ZIP_EXTRACT_PATCHED = True
    except Exception:  # noqa: BLE001 - 安装失败记录后回退，不阻塞既有加载路径
        logger.exception(
            "安装 apkInspector 有界解压 shim 失败，"
            "回退原行为（伪造声明大小的 zip 炸弹可能仍触发无界解压）"
        )


_BLOATED_MANIFEST_STREAM_THRESHOLD = 2 * 1024 * 1024
_PINNED_CHUNK_BYTES = 256 * 1024


class ApkInputChangedError(RuntimeError):
    """Raised when the backing APK bytes mutate after the acquisition digest was computed."""


def _read_exact_fd(fd: int, pos: int, n: int) -> bytes:
    """Read up to *n* bytes from *fd* at *pos* without altering the kernel file offset."""
    pread_fn = getattr(os, "pread", None)
    if callable(pread_fn):
        buf = bytearray()
        while len(buf) < n:
            part = cast(bytes, pread_fn(fd, n - len(buf), pos + len(buf)))
            if not part:
                break
            buf.extend(part)
        return bytes(buf)
    saved_pos = os.lseek(fd, 0, os.SEEK_CUR)
    try:
        os.lseek(fd, pos, os.SEEK_SET)
        buf = bytearray()
        while len(buf) < n:
            part = os.read(fd, n - len(buf))
            if not part:
                break
            buf.extend(part)
        return bytes(buf)
    finally:
        os.lseek(fd, saved_pos, os.SEEK_SET)


def _read_stream_exact_up_to(fh: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = fh.read(n - len(buf))
        if not part:
            break
        buf.extend(part)
    return bytes(buf)


def _open_shared_readonly(path: str, *, buffering: int = -1) -> BinaryIO:
    """Open a file read-only without blocking Windows overwrite/unlink in tests."""
    if sys.platform == "win32":
        import ctypes
        import ctypes.wintypes as wintypes
        import msvcrt

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        )
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL
        handle = k32.CreateFileW(
            path,
            0x80000000,  # GENERIC_READ
            0x00000007,  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            None,
            3,           # OPEN_EXISTING
            0x00000080,  # FILE_ATTRIBUTE_NORMAL
            None,
        )
        invalid = ctypes.c_void_p(-1).value
        if not handle or handle == invalid:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(int(handle), os.O_RDONLY)
        except OSError:
            k32.CloseHandle(handle)
            raise
        try:
            return cast(BinaryIO, os.fdopen(fd, "rb", buffering=buffering))
        except OSError:
            os.close(fd)
            raise
    return cast(BinaryIO, open(path, "rb", buffering=buffering))


def _close_file_quietly(fh: Any) -> None:
    if fh is None:
        return
    try:
        if not getattr(fh, "closed", False):
            fh.close()
    except OSError:
        logger.debug("Ignoring close error on pinned APK stream")


def _hash_pinned_stream_with_chunks(fh: BinaryIO) -> tuple[str, list[bytes], int]:
    """Hash a pinned binary stream once, returning (sha256_hex, per_256k_chunk_digests, file_size)."""
    prev = fh.tell()
    try:
        fh.seek(0)
        digest = hashlib.sha256()
        chunk_hashes: list[bytes] = []
        total = 0
        while True:
            chunk = _read_stream_exact_up_to(fh, _PINNED_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
            chunk_hashes.append(hashlib.sha256(chunk).digest())
        return digest.hexdigest(), chunk_hashes, total
    finally:
        fh.seek(prev)


def _sha256_pinned_stream(fh: BinaryIO) -> str:
    digest, _chunks, _size = _hash_pinned_stream_with_chunks(fh)
    return digest


class _StreamedAXMLAdapter:
    """Minimal AXMLPrinter-compatible adapter backed by a streamed lxml Element."""

    __slots__ = ("_root",)

    def __init__(self, root: Any) -> None:
        self._root = root

    def get_xml(self, pretty: bool = True) -> bytes:
        import lxml.etree as etree  # type: ignore[reportMissingModuleSource]

        return bytes(etree.tostring(self._root, encoding="utf-8", pretty_print=pretty))

    def get_buff(self) -> bytes:
        return self.get_xml(pretty=False)

    def get_xml_obj(self) -> Any:
        return self._root

    def is_valid(self) -> bool:
        return self._root is not None

    def is_packed(self) -> bool:
        return False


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


def _manifest_stream_candidates(
    fh: BinaryIO,
    cd_entry: Any,
    lh_entry: Any,
    total_len: int,
) -> list[tuple[int, int, int]]:
    """Return bounded (data_off, slice_len, method) candidates for streaming manifest recovery.

    Mirrors ``_bounded_extract_file_based_on_header_info`` compatibility for non-standard
    packer-spoofed ZIP compression methods (e.g., method 99 wrapping DEFLATE or STORED)
    while inspecting at most 4 bytes and never buffering the full manifest into RAM.
    """
    max_stream = 256 * 1024 * 1024
    data_off = (
        int(cd_entry.relative_offset_of_local_file_header)
        + 30
        + int(lh_entry.file_name_length)
        + int(lh_entry.extra_field_length)
    )
    if data_off < 0 or data_off >= total_len:
        return []
    avail = total_len - data_off
    lh_comp = int(getattr(lh_entry, "compressed_size", 0) or 0)
    lh_uncomp = int(getattr(lh_entry, "uncompressed_size", 0) or 0)
    cd_comp = int(getattr(cd_entry, "compressed_size", 0) or 0)
    cd_uncomp = int(getattr(cd_entry, "uncompressed_size", 0) or 0)
    if lh_comp == 0 or lh_uncomp == 0:
        eff_comp, eff_uncomp = cd_comp, cd_uncomp
    else:
        eff_comp, eff_uncomp = lh_comp, lh_uncomp

    def _clamped_len(primary: int, fallback_max: int) -> int:
        length = primary if primary > 0 else fallback_max
        if length <= 0 or length > max_stream:
            return 0
        return min(length, avail)

    method = int(lh_entry.compression_method)
    if method == zipfile.ZIP_STORED:
        slen = _clamped_len(eff_uncomp, max(lh_comp, cd_comp, lh_uncomp, cd_uncomp))
        return [(data_off, slen, zipfile.ZIP_STORED)] if slen > 0 else []
    if method == zipfile.ZIP_DEFLATED:
        slen = _clamped_len(eff_comp, max(lh_comp, cd_comp))
        return [(data_off, slen, zipfile.ZIP_DEFLATED)] if slen > 0 else []

    # Non-standard compression method (e.g., packer-spoofed method 99): peek only 4 bytes.
    prev = fh.tell()
    try:
        fh.seek(data_off)
        head4 = fh.read(4)
    finally:
        fh.seek(prev)

    stored_len = _clamped_len(eff_uncomp, max(eff_comp, lh_uncomp, cd_uncomp, lh_comp, cd_comp))
    defl_len = _clamped_len(eff_comp, max(lh_comp, cd_comp))
    out: list[tuple[int, int, int]] = []
    looks_raw_axml = head4[:2] == b"\x03\x00"
    if head4 == b"\x03\x00\x08\x00":
        if stored_len > 0:
            out.append((data_off, stored_len, zipfile.ZIP_STORED))
        if defl_len > 0 and eff_comp != eff_uncomp:
            out.append((data_off, defl_len, zipfile.ZIP_DEFLATED))
    elif eff_comp == eff_uncomp and eff_uncomp > 0:
        if stored_len > 0 and looks_raw_axml:
            out.append((data_off, stored_len, zipfile.ZIP_STORED))
        if defl_len > 0:
            out.append((data_off, defl_len, zipfile.ZIP_DEFLATED))
        if stored_len > 0 and not looks_raw_axml:
            out.append((data_off, stored_len, zipfile.ZIP_STORED))
    else:
        if defl_len > 0:
            out.append((data_off, defl_len, zipfile.ZIP_DEFLATED))
        if stored_len > 0 and looks_raw_axml:
            out.append((data_off, stored_len, zipfile.ZIP_STORED))
    return out


def _build_streaming_apk(path: str, base_apk_cls: type[Any]) -> Any:
    """Build a file-backed APK subclass that streams bloated AXML and avoids full-APK RAM copy."""
    if (
        getattr(base_apk_cls, "__module__", "") != "androguard.core.apk"
        or getattr(base_apk_cls.__init__, "__module__", "") != "androguard.core.apk"
    ):
        return base_apk_cls(path)

    from apkInspector.headers import ZipEntry
    from androguard.core import androconf
    from androguard.core.apk import APKV2SignatureBlock, BrokenAPKError
    from androguard.core.axml import AXMLPrinter
    from androguard.core.resources import public

    from fxapk.core.axml_stream import (
        AxmlStreamError,
        BytesSliceStream,
        ManifestSizeExceededError,
        ZipMemberStream,
        ZipSliceStream,
        parse_axml_to_etree,
    )

    attr_resolver = public.SYSTEM_RESOURCES["attributes"]["inverse"].get

    class _StreamingAPK(base_apk_cls):  # type: ignore[valid-type, misc]
        def __init__(self, filename: str) -> None:
            self.filename = filename
            self.xml = {}
            self.axml = {}
            self.arsc = {}
            self.package = ""
            self.androidversion = {}
            self.permissions = []
            self.uses_permissions = []
            self.declared_permissions = {}
            self.valid_apk = False
            self._is_signed_v2 = None
            self._is_signed_v3 = None
            self._v2_blocks = []
            self._is_signed_v31 = None
            self._v2_signing_data = None
            self._v3_signing_data = None
            self._v31_signing_data = None
            self._files = {}
            self.files_crc32 = {}
            self._APK__raw = b""
            self._acquisition_sha256: str = ""
            self._chunk_hashes: list[bytes] | None = None
            self._verified_file_size: int | None = None
            self._fh: BinaryIO | None = _open_shared_readonly(filename)
            weakref.finalize(self, _close_file_quietly, self._fh)
            try:
                acq_sha, acq_chunks, acq_size = _hash_pinned_stream_with_chunks(self._fh)
                self._acquisition_sha256 = acq_sha
                self._chunk_hashes = acq_chunks
                self._verified_file_size = acq_size
                self.zip = ZipEntry.parse(self._fh, True)
                if acq_size > 0:
                    tail_start = max(0, acq_size - min(acq_size, 65_535 + 22))
                    self._verify_span_chunks(tail_start, acq_size)
                self._apk_analysis()
            except Exception:
                self.close()
                raise

        def close(self) -> None:
            fh = getattr(self, "_fh", None)
            self._fh = None
            _close_file_quietly(fh)
            self._APK__raw = b""
            self.xml.clear()
            self.axml.clear()
            self.arsc.clear()

        def get_pinned_stream(self) -> BinaryIO | None:
            fh = getattr(self, "_fh", None)
            if fh is not None and not getattr(fh, "closed", False):
                return fh
            return None

        def get_acquisition_sha256(self) -> str:
            return self._acquisition_sha256

        def set_verified_chunks(self, chunk_hashes: list[bytes], file_size: int) -> None:
            self._chunk_hashes = list(chunk_hashes)
            self._verified_file_size = int(file_size)

        def _verify_span_chunks(self, start: int, end: int) -> None:
            if self._chunk_hashes is None or self._verified_file_size is None:
                return
            fh = self.get_pinned_stream()
            if fh is None:
                raise ApkInputChangedError("Pinned APK stream closed before verification")
            prev = fh.tell()
            fd: int | None = None
            raw_pos: int | None = None
            try:
                fd = fh.fileno()
                raw_pos = os.lseek(fd, 0, os.SEEK_CUR)
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size != self._verified_file_size:
                    raise ApkInputChangedError("APK file size changed after acquisition digest")
                if self._verified_file_size == 0 or start == end:
                    return
                if start < 0 or end < start or end > self._verified_file_size:
                    raise ApkInputChangedError("APK verification span out of bounds")
                first_chunk = start // _PINNED_CHUNK_BYTES
                last_chunk = (end - 1) // _PINNED_CHUNK_BYTES
                if last_chunk >= len(self._chunk_hashes):
                    raise ApkInputChangedError("APK chunk index out of bounds")
                for cidx in range(first_chunk, last_chunk + 1):
                    chunk_start = cidx * _PINNED_CHUNK_BYTES
                    expected_len = min(_PINNED_CHUNK_BYTES, self._verified_file_size - chunk_start)
                    raw_chunk = _read_exact_fd(fd, chunk_start, expected_len)
                    if (
                        len(raw_chunk) != expected_len
                        or hashlib.sha256(raw_chunk).digest() != self._chunk_hashes[cidx]
                    ):
                        raise ApkInputChangedError("APK bytes modified after acquisition")
            except ApkInputChangedError:
                raise
            except OSError as exc:
                raise ApkInputChangedError("APK stream verification I/O error") from exc
            finally:
                if fd is not None and raw_pos is not None:
                    try:
                        os.lseek(fd, raw_pos, os.SEEK_SET)
                    except OSError:
                        logger.debug("Ignoring kernel fd seek restore error on pinned APK stream")
                try:
                    fh.seek(prev)
                except OSError:
                    logger.debug("Ignoring seek restore error on pinned APK stream")

        def _verify_all_chunks_on_fh(self) -> None:
            if self._verified_file_size is None:
                return
            self._verify_span_chunks(0, self._verified_file_size)

        def _verify_member_span_on_fh(self, filename: str) -> None:
            if self._chunk_hashes is None or self._verified_file_size is None:
                return
            fh = self.get_pinned_stream()
            if fh is None:
                raise ApkInputChangedError("Pinned APK stream closed before member read")
            cd = self.zip.central_directory.entries.get(filename)
            if cd is None:
                return
            lh = self.zip.local_headers.get(filename)
            prev = fh.tell()
            fd: int | None = None
            raw_pos: int | None = None
            try:
                fd = fh.fileno()
                raw_pos = os.lseek(fd, 0, os.SEEK_CUR)
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size != self._verified_file_size:
                    raise ApkInputChangedError("APK file size changed after acquisition digest")
                lh_off = int(cd.relative_offset_of_local_file_header)
                if lh_off < 0 or lh_off + 30 > self._verified_file_size:
                    raise ApkInputChangedError("APK local header offset out of bounds")
                lh_raw = _read_exact_fd(fd, lh_off, 30)
                if len(lh_raw) < 30 or lh_raw[:4] != b"PK\x03\x04":
                    raise ApkInputChangedError("APK local header signature changed")
                l_flags, l_method = struct.unpack_from("<HH", lh_raw, 6)
                l_comp_raw, l_uncomp_raw = struct.unpack_from("<II", lh_raw, 18)
                fname_len, extra_len = struct.unpack_from("<HH", lh_raw, 26)
                cd_comp = int(getattr(cd, "compressed_size", 0) or 0)
                cd_uncomp = int(getattr(cd, "uncompressed_size", 0) or 0)
                cd_flags = int(getattr(cd, "flags", 0) or 0)
                # Mirror _bounded_extract_file_based_on_header_info size/method precedence so every
                # byte the extractor (or fallback) can actually consume is verified against acquisition chunks.
                lh_comp = int(getattr(lh, "compressed_size", 0) or l_comp_raw) if lh is not None else l_comp_raw
                lh_uncomp = int(getattr(lh, "uncompressed_size", 0) or l_uncomp_raw) if lh is not None else l_uncomp_raw
                if lh_comp == 0 or lh_uncomp == 0:
                    eff_comp, eff_uncomp = cd_comp, cd_uncomp
                else:
                    eff_comp, eff_uncomp = lh_comp, lh_uncomp
                data_start = lh_off + 30 + fname_len + extra_len
                if data_start > self._verified_file_size:
                    raise ApkInputChangedError("APK member data start out of bounds")
                if min(eff_comp, eff_uncomp, cd_comp, cd_uncomp, lh_comp, lh_uncomp) < 0:
                    self._verify_all_chunks_on_fh()
                    return
                if l_method == 0:
                    span_len = max(eff_uncomp, eff_comp, lh_uncomp, lh_comp, cd_uncomp, cd_comp)
                elif l_method == 8:
                    span_len = max(eff_comp, lh_comp, cd_comp)
                else:
                    span_len = max(eff_comp, eff_uncomp, lh_comp, lh_uncomp, cd_comp, cd_uncomp)
                if ((cd_flags | l_flags) & 0x08) and span_len == 0 and max(cd_uncomp, eff_uncomp, lh_uncomp) > 0:
                    self._verify_all_chunks_on_fh()
                    return
                data_end = min(self._verified_file_size, data_start + span_len)
                self._verify_span_chunks(lh_off, max(data_start, data_end))
            except ApkInputChangedError:
                raise
            except OSError as exc:
                raise ApkInputChangedError("APK member verification I/O error") from exc
            finally:
                if fd is not None and raw_pos is not None:
                    try:
                        os.lseek(fd, raw_pos, os.SEEK_SET)
                    except OSError:
                        logger.debug("Ignoring kernel fd seek restore error after member span check")
                try:
                    fh.seek(prev)
                except OSError:
                    logger.debug("Ignoring seek restore error after member span check")

        def get_file(self, filename: str) -> bytes:
            self._verify_member_span_on_fh(filename)
            data = super().get_file(filename)
            self._verify_member_span_on_fh(filename)
            return data

        def get_raw(self) -> bytes:
            cached = getattr(self, "_APK__raw", b"")
            if cached:
                return cached
            fh = self.get_pinned_stream()
            if fh is not None:
                prev = fh.tell()
                try:
                    self._verify_all_chunks_on_fh()
                    fh.seek(0)
                    raw_bytes = fh.read()
                    self._verify_all_chunks_on_fh()
                    return raw_bytes
                finally:
                    fh.seek(prev)
            with open(self.filename, "rb") as stream:
                return stream.read()

        def parse_v2_v3_signature(self) -> None:
            fh = self.get_pinned_stream()
            if fh is None:
                super().parse_v2_v3_signature()
                return
            max_sig_block_bytes = 16 * 1024 * 1024
            max_sig_block_pairs = 1024
            prev = fh.tell()
            try:
                fh.seek(0, io.SEEK_END)
                size = fh.tell()
                if self._verified_file_size is not None and size != self._verified_file_size:
                    raise ApkInputChangedError("APK size changed before v2/v3 signature parse")
                if size < 22:
                    return
                # Bounded EOCD search across at most the final (65535 + 22) bytes, verified against acquisition chunks.
                tail_len = min(size, 65_535 + 22)
                tail_start = size - tail_len
                self._verify_span_chunks(tail_start, size)
                fh.seek(tail_start)
                tail = fh.read(tail_len)
                self._verify_span_chunks(tail_start, size)
                offset_central: int | None = None
                pos = tail.rfind(self._PK_END_OF_CENTRAL_DIR, 0, len(tail) - 18)
                while pos >= 0:
                    (
                        _this_disk,
                        _disk_central,
                        _this_entries,
                        _total_entries,
                        _size_central,
                        candidate_offset,
                        comment_len,
                    ) = struct.unpack_from("<HHHHIIH", tail, pos + 4)
                    if pos + 22 + comment_len == len(tail):
                        offset_central = candidate_offset
                        break
                    pos = tail.rfind(self._PK_END_OF_CENTRAL_DIR, 0, pos + 3)
                if not offset_central or offset_central + 4 > size:
                    return
                cd_probe_start = max(0, offset_central - 24)
                cd_probe_end = min(size, offset_central + 4)
                self._verify_span_chunks(cd_probe_start, cd_probe_end)
                fh.seek(offset_central)
                cd_sig = fh.read(4)
                if len(cd_sig) != 4 or cd_sig != self._PK_CENTRAL_DIR:
                    raise BrokenAPKError("No Central Dir at specified offset")
                end_offset = offset_central
                if end_offset < 24:
                    return
                fh.seek(end_offset - 24)
                footer = fh.read(24)
                self._verify_span_chunks(cd_probe_start, cd_probe_end)
                if len(footer) != 24:
                    raise BrokenAPKError("Truncated APK Signing Block footer")
                size_of_block, magic = struct.unpack("<Q16s", footer)
                if magic != self._APK_SIG_MAGIC:
                    self._is_signed_v2 = False
                    self._is_signed_v3 = False
                    self._is_signed_v31 = False
                    return
                if (
                    size_of_block < 24
                    or size_of_block > max_sig_block_bytes
                    or size_of_block + 8 > end_offset
                ):
                    raise BrokenAPKError("Invalid APK Signing Block size")
                block_start = end_offset - size_of_block - 8
                self._verify_span_chunks(block_start, end_offset)
                fh.seek(block_start)
                hdr = fh.read(8)
                if len(hdr) != 8:
                    raise BrokenAPKError("Truncated APK Signing Block header")
                (size_of_block_start,) = struct.unpack("<Q", hdr)
                if size_of_block_start != size_of_block:
                    raise BrokenAPKError("Sizes at beginning and end does not match!")
                pairs_end = end_offset - 24
                pair_count = 0
                parsed_blocks: list[Any] = []
                while fh.tell() < pairs_end:
                    pair_count += 1
                    if pair_count > max_sig_block_pairs:
                        raise BrokenAPKError("APK Signing Block pair count exceeded")
                    remaining = pairs_end - fh.tell()
                    if remaining < 12:
                        raise BrokenAPKError("Truncated APK Signing Block pair header")
                    pair_hdr = fh.read(12)
                    if len(pair_hdr) != 12:
                        raise BrokenAPKError("Truncated APK Signing Block pair header")
                    pair_size, key = struct.unpack("<QI", pair_hdr)
                    if pair_size < 4 or pair_size - 4 > remaining - 12:
                        raise BrokenAPKError("Invalid APK Signing Block pair size")
                    val_len = pair_size - 4
                    value = fh.read(val_len)
                    if len(value) != val_len:
                        raise BrokenAPKError("Truncated APK Signing Block pair value")
                    is_dup = key in [b.id for b in parsed_blocks]
                    parsed_blocks.append(APKV2SignatureBlock(key, is_dup, value))
                self._verify_span_chunks(block_start, end_offset)
                self._verify_span_chunks(tail_start, size)
                self._v2_blocks = parsed_blocks
                block_ids = [b.id for b in self._v2_blocks]
                self._is_signed_v2 = self._APK_SIG_KEY_V2_SIGNATURE in block_ids
                self._is_signed_v3 = self._APK_SIG_KEY_V3_SIGNATURE in block_ids
                self._is_signed_v31 = self._APK_SIG_KEY_V31_SIGNATURE in block_ids
            finally:
                fh.seek(prev)

        def _stream_manifest_etree(self) -> Any | None:
            fh = self.get_pinned_stream()
            if fh is None:
                return None
            prev = fh.tell()
            try:
                self._verify_member_span_on_fh("AndroidManifest.xml")
                try:
                    with zipfile.ZipFile(fh, "r") as zf:
                        info = zf.getinfo("AndroidManifest.xml")
                        root = parse_axml_to_etree(
                            lambda: ZipMemberStream(zf, info),
                            expected_uncomp_size=None,
                            attr_id_resolver=attr_resolver,
                            nsmap_sanitizer=_sanitize_nsmap,
                        )
                    self._verify_member_span_on_fh("AndroidManifest.xml")
                    return root
                except (ManifestSizeExceededError, ApkInputChangedError):
                    raise
                except (KeyError, zipfile.BadZipFile, NotImplementedError, AxmlStreamError) as exc:
                    logger.debug(
                        "ZipFile streaming AXML fell back to local-header slice: %s",
                        type(exc).__name__,
                    )
                cd_entry = self.zip.central_directory.entries.get("AndroidManifest.xml")
                lh_entry = self.zip.local_headers.get("AndroidManifest.xml")
                if cd_entry is None or lh_entry is None:
                    return None
                fh.seek(0, io.SEEK_END)
                total_len = fh.tell()
                self._verify_member_span_on_fh("AndroidManifest.xml")
                candidates = _manifest_stream_candidates(fh, cd_entry, lh_entry, total_len)
                if not candidates:
                    return None
                last_exc: Exception | None = None
                for data_off, slice_len, cand_method in candidates:
                    try:
                        # Stream directly from pinned fh without materializing comp_data in RAM,
                        # and do not pass an untrusted underreported declared size on the unsigned path.
                        root = parse_axml_to_etree(
                            lambda off=data_off, length=slice_len, m=cand_method: ZipSliceStream.from_file_slice(
                                fh,
                                off,
                                length,
                                m,
                                expected_uncomp_size=None,
                                verify_integrity=False,
                            ),
                            expected_uncomp_size=None,
                            attr_id_resolver=attr_resolver,
                            nsmap_sanitizer=_sanitize_nsmap,
                        )
                        self._verify_member_span_on_fh("AndroidManifest.xml")
                        return root
                    except (ManifestSizeExceededError, ApkInputChangedError):
                        raise
                    except AxmlStreamError as exc:
                        last_exc = exc
                        logger.debug(
                            "Streaming manifest candidate method=%d failed (%s)",
                            cand_method,
                            exc.reason_code,
                        )
                if last_exc is not None:
                    logger.warning(
                        "Streaming AXML parse failed: %s", safe_exception_diagnostic(last_exc)
                    )
                return None
            except ApkInputChangedError:
                raise
            except Exception as exc:  # noqa: BLE001 - streaming fallback fails closed to invalid manifest
                logger.warning("Streaming AXML parse failed: %s", safe_exception_diagnostic(exc))
                return None
            finally:
                fh.seek(prev)

        def _populate_from_manifest_root(self, i: str) -> None:
            root = self.xml.get(i)
            if root is None or root.tag != "manifest":
                return
            self.package = self.get_attribute_value("manifest", "package")
            self.androidversion["Code"] = self.get_attribute_value("manifest", "versionCode")
            self.androidversion["Name"] = self.get_attribute_value("manifest", "versionName")
            permission = list(self.get_all_attribute_value("uses-permission", "name"))
            self.permissions = list(set(self.permissions + permission))
            for uses_permission in self.find_tags("uses-permission"):
                self.uses_permissions.append(
                    [
                        self.get_value_from_tag(uses_permission, "name"),
                        self._get_permission_maxsdk(uses_permission),
                    ]
                )
            for d_perm_item in self.find_tags("permission"):
                d_perm_name = self._get_res_string_value(
                    str(self.get_value_from_tag(d_perm_item, "name"))
                )
                d_perm_details = {
                    "label": self._get_res_string_value(
                        str(self.get_value_from_tag(d_perm_item, "label"))
                    ),
                    "description": self._get_res_string_value(
                        str(self.get_value_from_tag(d_perm_item, "description"))
                    ),
                    "permissionGroup": self._get_res_string_value(
                        str(self.get_value_from_tag(d_perm_item, "permissionGroup"))
                    ),
                    "protectionLevel": self._get_res_string_value(
                        str(self.get_value_from_tag(d_perm_item, "protectionLevel"))
                    ),
                }
                self.declared_permissions[d_perm_name] = d_perm_details
            self.valid_apk = True

        def _apk_analysis(self) -> None:
            i = "AndroidManifest.xml"
            cd_entry = self.zip.central_directory.entries.get(i)
            if cd_entry is None:
                logger.warning("Missing AndroidManifest.xml. Is this an APK file?")
            else:
                lh_entry = self.zip.local_headers.get(i)
                declared_size = max(
                    int(getattr(cd_entry, "uncompressed_size", 0) or 0),
                    int(getattr(lh_entry, "uncompressed_size", 0) or 0) if lh_entry else 0,
                )
                use_stream = declared_size > _BLOATED_MANIFEST_STREAM_THRESHOLD
                manifest_data: bytes | None = None

                if not use_stream:
                    # Probe actual inflated size up to 2 MiB + 1 so under-declared bloated
                    # manifests never inflate 100+ MiB into RAM before streaming kicks in.
                    # When global _MAX_DECOMPRESSED_FILE_BYTES is tighter than the streaming
                    # threshold, route directly to the bounded extractor so zip-bomb limits
                    # fire deterministically without bypassing _MAX_DECOMPRESSED_FILE_BYTES.
                    fh = self.get_pinned_stream()
                    if fh is not None and _MAX_DECOMPRESSED_FILE_BYTES > _BLOATED_MANIFEST_STREAM_THRESHOLD:
                        prev = fh.tell()
                        try:
                            self._verify_member_span_on_fh(i)
                            with zipfile.ZipFile(fh, "r") as zf:
                                info = zf.getinfo(i)
                                if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                                    with zf.open(info, "r") as mfp:
                                        probe = mfp.read(_BLOATED_MANIFEST_STREAM_THRESHOLD + 1)
                                        decomp = getattr(mfp, "_decompressor", None)
                                        if (
                                            len(probe) <= _BLOATED_MANIFEST_STREAM_THRESHOLD
                                            and info.compress_type == zipfile.ZIP_DEFLATED
                                            and decomp is not None
                                            and getattr(decomp, "eof", True) is False
                                        ):
                                            raise zipfile.BadZipFile("truncated deflate stream")
                                    self._verify_member_span_on_fh(i)
                                    if len(probe) > _BLOATED_MANIFEST_STREAM_THRESHOLD:
                                        use_stream = True
                                    else:
                                        manifest_data = probe
                        except ApkInputChangedError:
                            raise
                        except Exception as exc:  # noqa: BLE001 - fall back to apkInspector reader
                            logger.debug("ZipFile manifest probe fallback: %s", type(exc).__name__)
                        finally:
                            fh.seek(prev)
                    if not use_stream and manifest_data is None:
                        # Strictly bound fallback manifest extraction to 2 MiB so tampered
                        # compression methods (e.g., method 99 falling back to raw DEFLATE)
                        # can never inflate 40+ MiB into RAM.
                        cap_token = _MEMBER_READ_CAP.set(
                            _MemberReadCap(_BLOATED_MANIFEST_STREAM_THRESHOLD)
                        )
                        try:
                            if fh is not None:
                                prev_fb = fh.tell()
                                try:
                                    self._verify_member_span_on_fh(i)
                                    manifest_data, _ind = _bounded_extract_file_based_on_header_info(
                                        fh,
                                        self.zip.get_local_header_dict(i),
                                        self.zip.get_central_directory_entry_dict(i),
                                    )
                                    self._verify_member_span_on_fh(i)
                                finally:
                                    fh.seek(prev_fb)
                            else:
                                manifest_data = self.zip.read(i)
                            if (
                                manifest_data is not None
                                and len(manifest_data) > _BLOATED_MANIFEST_STREAM_THRESHOLD
                            ):
                                manifest_data = None
                                use_stream = True
                        except ApkInputChangedError:
                            raise
                        except ZipEntryTooLargeError:
                            if _MAX_DECOMPRESSED_FILE_BYTES <= _BLOATED_MANIFEST_STREAM_THRESHOLD:
                                raise
                            manifest_data = None
                            use_stream = True
                        except (KeyError, ValueError, OSError, zlib.error) as exc:
                            logger.debug(
                                "Bounded manifest fallback read failed (%s)",
                                type(exc).__name__,
                            )
                            manifest_data = None
                        finally:
                            _MEMBER_READ_CAP.reset(cap_token)

                if use_stream:
                    root = self._stream_manifest_etree()
                    if root is not None:
                        self.axml[i] = _StreamedAXMLAdapter(root)
                        self.xml[i] = root
                        self._populate_from_manifest_root(i)
                elif manifest_data is not None:
                    ap = None
                    try:
                        ap = AXMLPrinter(manifest_data)
                    except Exception as exc:  # noqa: BLE001 - fall back to streaming AXML on broken/decoy chunks
                        logger.debug(
                            "AXMLPrinter raised %s on small manifest; trying axml_stream",
                            type(exc).__name__,
                        )
                    if ap is not None and ap.is_valid():
                        root_obj = ap.get_xml_obj()
                        if root_obj is not None and root_obj.tag == "manifest":
                            self.axml[i] = ap
                            self.xml[i] = root_obj
                            self._populate_from_manifest_root(i)
                    if not self.valid_apk:
                        try:
                            root = parse_axml_to_etree(
                                lambda: BytesSliceStream(manifest_data),
                                expected_uncomp_size=len(manifest_data),
                                attr_id_resolver=attr_resolver,
                                nsmap_sanitizer=_sanitize_nsmap,
                            )
                            if root is not None and root.tag == "manifest":
                                self.axml[i] = _StreamedAXMLAdapter(root)
                                self.xml[i] = root
                                self._populate_from_manifest_root(i)
                        except Exception as exc:  # noqa: BLE001
                            logger.debug(
                                "axml_stream fallback on small manifest declined: %s",
                                type(exc).__name__,
                            )
                    if not self.valid_apk:
                        # Under-declared DEFLATED manifests can be silently truncated by ZipFile
                        # probe at the CD's tiny file_size; retry full streaming parse from fh.
                        root = self._stream_manifest_etree()
                        if root is not None and root.tag == "manifest":
                            self.axml[i] = _StreamedAXMLAdapter(root)
                            self.xml[i] = root
                            self._populate_from_manifest_root(i)

            self.permission_module = androconf.load_api_specific_resource_module(
                "aosp_permissions", self.get_target_sdk_version()
            )
            self.permission_module_min_sdk = androconf.load_api_specific_resource_module(
                "aosp_permissions", self.get_min_sdk_version()
            )

    return _StreamingAPK(path)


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
        for name in names:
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
    - androguard 的 import 只允许出现在本文件。
    """
    _silence_androguard_logging()  # 用 androguard 前才禁其 loguru（避免启动期白付 loguru）
    _relax_hiddenapi_flags()  # 别让 androguard 不认识的 hidden-api flag 把整个 DEX 拒在门外
    from androguard.core.dex import DEX
    from fxapk.core.dex_string_deobf import DeobfBudget

    out: list = []
    failures: list[dict[str, str]] = []
    remaining = _DEX_TOTAL_LIMIT_BYTES if byte_budget is None else byte_budget
    count_budget = _DEX_COUNT_LIMIT if count_budget is None else count_budget
    active_deobf_budget = deobf_budget if deobf_budget is not None else DeobfBudget()
    for index, path in enumerate(extra_dex):
        digest = ""
        try:
            if index >= count_budget or remaining <= 0:
                raise ZipEntryTooLargeError(str(path), max(0, remaining))
            limit = min(_DEX_SINGLE_LIMIT_BYTES, remaining)
            with Path(path).open("rb") as stream:
                buff = stream.read(limit + 1)
            if len(buff) > limit:
                raise ZipEntryTooLargeError(str(path), limit)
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


#: meta.extra_dex_visibility 里保留的失败明细上限——成批不兼容时逐条列会把 meta 撑肿，
#: 失败**总数**与错误类型分布才是判读要用的，逐条只留头几条做样例。
_MAX_EXTRA_DEX_FAILURE_SAMPLES = 10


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
        "failure_samples": failures[:_MAX_EXTRA_DEX_FAILURE_SAMPLES],
    }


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
_DEX_SINGLE_LIMIT_BYTES = 256 * 1024 * 1024
_DEX_TOTAL_LIMIT_BYTES = 1024 * 1024 * 1024
_DEX_COUNT_LIMIT = 200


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
        infos = _read_central_directory(path, log_failure=False)
        if infos is None:  # 打不开/非 zip：交既有错误路径，不在此提前判死
            return
    total = 0
    count = 0
    for info in infos:
        if not _is_dex_entry_name(info.filename):
            continue
        if info.file_size > _DEX_SINGLE_LIMIT_BYTES:
            raise ApkParseError(
                f"拒绝加载 APK（DEX 条目 {info.filename} 声明解压 {info.file_size} 字节 > "
                f"{_DEX_SINGLE_LIMIT_BYTES} 上限）：{path}"
            )
        total += info.file_size
        count += 1
    if count > _DEX_COUNT_LIMIT or total > _DEX_TOTAL_LIMIT_BYTES:
        raise ApkParseError(
            f"拒绝加载 APK（{count} 个 DEX 条目共声明解压 {total} 字节，超出 "
            f"{_DEX_COUNT_LIMIT} 个 / {_DEX_TOTAL_LIMIT_BYTES} 字节聚合预算）：{path}"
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
        infos = _read_central_directory(path, log_failure=True)
        if infos is None:
            return

    deferred: list[str] = []
    for info in infos:
        if info.file_size <= _MAX_DECOMPRESSED_FILE_BYTES:
            continue
        if _EAGERLY_DECOMPRESSED_RE.match(info.filename):
            raise ApkParseError(
                f"拒绝加载 APK（核心条目 {info.filename} 声明解压 {info.file_size} 字节 > "
                f"{_MAX_DECOMPRESSED_FILE_BYTES} 上限，疑 zip 炸弹）：{path}"
            )
        deferred.append(f"{info.filename}({info.file_size}B)")
    if deferred:
        logger.warning(
            "[apk] %d 个非核心条目声明解压超 %d 上限，已跳过该条目、继续分析（疑「拒绝分析」式诱饵炸弹）：%s",
            len(deferred), _MAX_DECOMPRESSED_FILE_BYTES, "、".join(deferred[:5]),
        )


_SPLIT_COUNT_LIMIT = 32
_SPLIT_APK_BYTES = 64 * 1024**2
_SPLIT_TOTAL_BYTES = 128 * 1024**2
_SPLIT_ENTRY_LIMIT = 8192
_SPLIT_PREFIX = "__fxapk_splits__"
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _split_input(path: Path) -> bool:
    return path.suffix.lower() in {".xapk", ".apks"} or path.is_dir()


def _anchored_split_dirs_supported() -> bool:
    return os.name == "nt" or (os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd
            and os.stat in os.supports_follow_symlinks and os.scandir in os.supports_fd
            and all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")))


@contextmanager
def _open_split_directory(path: Path, expected: os.stat_result) -> Iterator[int | Path]:
    if not _anchored_split_dirs_supported():
        raise ApkParseError("Secure split directory handles are unavailable; use a split archive.")
    absolute = path.absolute()
    if ".." in absolute.parts:
        raise ApkParseError("Split directory parent traversal is not supported.")
    if os.name == "nt":
        from fxapk.core.evidence_archive import _name, _regular, _windows_split_pin

        if not re.fullmatch(r"[A-Za-z]:\\", absolute.anchor):
            raise ApkParseError("Split directory requires a local drive path.")
        if len(absolute.parts) > 128:
            raise ApkParseError("Split directory path depth budget exceeded.")
        # Keep the entire path chain pinned, not just its leaf. No path-based
        # enumeration or child open can traverse a replaced ancestor.
        with ExitStack() as pins:
            current = Path(absolute.anchor)
            for part in ("", *absolute.parts[1:]):
                if part:
                    _name(part)
                    current /= part
                before = expected if current == absolute else _regular(current, directory=True)
                pins.enter_context(_windows_split_pin(current, before, directory=True))
            yield absolute
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY") | getattr(os, "O_NOFOLLOW")
    fd = os.open(absolute.anchor, flags)
    try:
        for part in absolute.parts[1:]:
            before = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(before.st_mode) or not before.st_ino:
                raise ApkParseError("Split directory identity could not be established.")
            child = os.open(part, flags, dir_fd=fd)
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise ApkParseError("Split directory identity changed.")
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        opened = os.fstat(fd)
        if not expected.st_ino or (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
            raise ApkParseError("Split directory identity changed.")
        yield fd
    finally:
        os.close(fd)


def _split_payloads(path: Path, deadline: float) -> tuple[dict[str, bytes], str, str]:
    from fxapk.core.evidence_archive import (
        BoundedApkZip, Limits, _identity, _key, _name, _regular, _windows_split_pin, read_bounded_regular_file,
    )

    if path.is_dir():
        directory_info = _regular(path, directory=True)
        with _open_split_directory(path, directory_info) as fd:
            def inventory() -> dict[str, os.stat_result]:
                paths: dict[str, os.stat_result] = {}
                with os.scandir(fd) as children:
                    for index, child in enumerate(children):
                        if index >= _SPLIT_ENTRY_LIMIT or time.monotonic() > deadline:
                            raise ApkParseError("Split directory entry or time budget exceeded.")
                        candidate = child.name.rstrip(" .") if isinstance(fd, Path) else child.name
                        if Path(candidate).suffix.lower() == ".apk":
                            name = _name(child.name)
                            if name in paths:
                                raise ApkParseError("Split directory has ambiguous names.")
                            if isinstance(fd, Path):
                                paths[name] = _regular(fd / name)
                            else:
                                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                                if not stat.S_ISREG(info.st_mode) or not info.st_ino:
                                    raise ApkParseError("Split directory APK is not a regular file.")
                                if info.st_ino != child.inode():
                                    raise ApkParseError("Split directory APK identity changed.")
                                paths[name] = info
                if not 2 <= len(paths) <= _SPLIT_COUNT_LIMIT or len({_key(n) for n in paths}) != len(paths):
                    raise ApkParseError("Split directory has an invalid APK count or ambiguous names.")
                return paths

            anchored_info = directory_info if isinstance(fd, Path) else os.fstat(fd)
            paths = inventory()
            payloads: dict[str, bytes] = {}
            remaining = _SPLIT_TOTAL_BYTES
            with ExitStack() as pins:
                for name, expected in sorted(paths.items()):
                    if time.monotonic() > deadline:
                        raise ApkParseError("Split directory time budget exceeded.")
                    cap = min(_SPLIT_APK_BYTES, remaining)
                    if isinstance(fd, Path):
                        if expected.st_size > cap:
                            raise ApkParseError("Split directory APK byte budget exceeded.")
                        stream = pins.enter_context(_windows_split_pin(fd / name, expected))
                        assert stream is not None
                        raw = stream.read(expected.st_size + 1)
                        if len(raw) != expected.st_size or _identity(os.fstat(stream.fileno())) != _identity(expected):
                            raise ApkParseError("Split directory APK identity changed.")
                    else:
                        raw = read_bounded_regular_file(Path(name), cap, dir_fd=fd, expected=expected)
                    remaining -= len(raw)
                    payloads[name] = raw
                after = inventory()
                final_info = _regular(fd, directory=True) if isinstance(fd, Path) else os.fstat(fd)
                if (after.keys() != paths.keys()
                        or any(_identity(after[n]) != _identity(i) for n, i in paths.items())
                        or _identity(final_info) != _identity(anchored_info)):
                    raise ApkParseError("Split directory inventory changed.")
        return payloads, "", "directory"
    for parent in reversed(path.absolute().parents):
        _regular(parent, directory=True)
    raw = read_bounded_regular_file(path, _SPLIT_TOTAL_BYTES)
    kind = path.suffix.lower()[1:]
    archive = BoundedApkZip(raw, Limits(
        archive_bytes=_SPLIT_TOTAL_BYTES, total_bytes=_SPLIT_TOTAL_BYTES,
        member_bytes=_SPLIT_APK_BYTES, members=512, metadata_bytes=1024**2,
    ), deadline)
    names = sorted(name for name in archive.files if name.lower().endswith(".apk"))
    if not 2 <= len(names) <= _SPLIT_COUNT_LIMIT:
        raise ApkParseError("Split archive must contain one bounded set of APKs.")
    return {name: archive.read(name, _SPLIT_APK_BYTES) for name in names}, hashlib.sha256(raw).hexdigest(), kind


def _verified_split_signer(
    command: tuple[list[str], dict[str, str]], staging: Path, deadline: float,
) -> tuple[str, list[str]]:
    """Verify content, not just the presence of a signer certificate.

    First verify the full supported range with warnings treated as errors.
    Then compare the signer selected by each API window with that result.
    """
    prefix, injected_env = command

    def verify(min_sdk: str, *, legacy: bool = False, v3_verified: bool = False) -> tuple[str, str]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ApkParseError("Split verification time budget exceeded.")
        args = [*prefix, "verify", "--verbose", "--print-certs",
                *([] if legacy else ["-Werr"]), "--min-sdk-version", min_sdk,
                *(["--max-sdk-version", "27"] if legacy else []), str(staging.absolute())]
        # Windows batch launchers may interpret shell syntax even without shell=True.
        if os.name == "nt" and Path(prefix[0]).suffix.lower() in {".bat", ".cmd"}:
            if any(re.search(r'[&|<>^%!()"\r\n]', arg) for arg in args):
                raise ApkParseError("Split verifier batch launcher path is not supported.")
        proc = proctree.run_owned(
            args, env={**os.environ, **injected_env}, timeout=min(15, remaining),
            max_stdout_bytes=64 * 1024, max_stderr_bytes=64 * 1024,
        )
        if not proc.ownership_complete or not proc.termination_complete or proc.forced_tree_kill:
            raise ApkParseError("Split verifier process-tree ownership or cleanup was not verified.")
        if proc.timed_out or proc.reason_codes:
            raise ApkParseError("Split verifier execution did not complete within its capture policy.")
        if proc.returncode or not re.search(r"^Number of signers: 1\s*$", proc.stdout, re.M):
            raise ApkParseError("Split signature invalid or signer identity ambiguous.")
        # apksigner 35 reports v2's signed reference to v3 as unknown when
        # the window excludes API 28. Do not waive a nonzero verifier exit.
        legacy_warning = (
            "WARNING: APK Signature Scheme v2 signer #1: APK Signature Scheme v2 signer: "
            "0 references unknown APK signature scheme ID: 3"
        )
        diagnostics = [line for line in proc.stdout.splitlines() if line.lstrip().startswith(("WARNING", "ERROR"))]
        if proc.stderr or (diagnostics and not (legacy and v3_verified and diagnostics == [legacy_warning])):
            raise ApkParseError("Split signature verifier reported an unexpected diagnostic.")
        lines = proc.stdout.splitlines()
        digest_lines = [line for line in lines if " certificate SHA-256 digest:" in line]
        stamp_lines = [
            line for line in digest_lines
            if re.fullmatch(r"Source Stamp Signer:? certificate SHA-256 digest: [0-9a-fA-F]{64}", line)
        ]
        if stamp_lines:
            stamp_status = [line for line in lines if line.startswith("Verified for SourceStamp:")]
            if len(stamp_lines) != 1 or stamp_status != ["Verified for SourceStamp: true"]:
                raise ApkParseError("Split signer certificate could not be verified.")
            # Source Stamp authenticates distribution, not the app's signing identity.
            digest_lines.remove(stamp_lines[0])
        if len(digest_lines) != 1:
            raise ApkParseError("Split signer certificate could not be verified.")
        # Build Tools 37 identifies the signer by its signature scheme in each API window.
        cert = re.fullmatch(
            r"(?:Signer #1|V2 Signer:|V3\.0 Signer:) certificate SHA-256 digest: ([0-9a-fA-F]{64})",
            digest_lines[0],
        )
        if cert is None:
            raise ApkParseError("Split signer certificate could not be verified.")
        return cert.group(1).lower(), proc.stdout

    def scheme(output: str, version: str) -> bool:
        return bool(re.search(rf"^Verified using {re.escape(version)} scheme .*: true\s*$", output, re.M))

    signer, full = verify("24")
    v3 = scheme(full, "v3")
    legacy_signer, legacy = verify("24", legacy=True, v3_verified=v3)
    current, output = verify("28")
    if (signer != legacy_signer or signer != current or not scheme(full, "v2")
            or not scheme(legacy, "v2") or scheme(legacy, "v3")
            or v3 != scheme(output, "v3") or not (v3 or scheme(output, "v2"))
            or any(scheme(result, "v3.1") for result in (full, legacy, output))):
        raise ApkParseError("Split signer is not supported consistently across signature schemes.")
    schemes = ["v2"]
    if v3:
        schemes.append("v3")
    return signer, schemes


def _require_unrotated_v3(parsed: Any) -> None:
    """Reject SDK-specific v3 signers and embedded proof-of-rotation records."""
    parsed.parse_v3_signing_block()
    signers = parsed._v3_signing_data
    if len(signers) != 1:
        raise ApkParseError("Split v3 signer identity is ambiguous across SDK versions.")
    attrs = signers[0].signed_data.additional_attributes
    if not isinstance(attrs, bytes):
        raise ApkParseError("Split v3 signer attributes could not be verified.")
    offset = 0
    while offset < len(attrs):
        if len(attrs) - offset < 8:
            raise ApkParseError("Split v3 signer attributes are invalid.")
        size, attr_id = struct.unpack_from("<II", attrs, offset)
        if not 4 <= size <= len(attrs) - offset - 4:
            raise ApkParseError("Split v3 signer attributes are invalid.")
        if attr_id == 0x3BA06F8C:
            raise ApkParseError("Split v3 signer rotation is not supported.")
        offset += size + 4


@dataclass
class _VerifiedSplit:
    split_id: str
    path: str
    sha256: str
    manifest: Any
    files: dict[str, bytes]


_SPLIT_MANIFEST_BYTES = 1024**2
_SPLIT_AXML_WORK = 2 * 1024**2
_AXML_ABSENT = 0xFFFFFFFF


def _preflight_split_manifest(raw: bytes) -> None:
    """Bound the binary structure and referenced text before invoking androguard.

    The ZIP byte limit alone does not bound repeated string references or the
    namespace maps copied into element nodes. Styles are not needed for manifest
    identity and are intentionally unsupported here.
    """
    def require(condition: bool) -> None:
        if not condition:
            raise ApkParseError("Split Android manifest exceeds the compiled XML policy.")

    require(36 <= len(raw) <= _SPLIT_MANIFEST_BYTES)
    require(struct.unpack_from("<HHI", raw) == (_AXML_TYPE, 8, len(raw)))
    pool_type, header, size, count, styles, flags, start, style_start = struct.unpack_from("<HH6I", raw, 8)
    require(pool_type == 1 and header == 28 and size % 4 == 0 and size <= len(raw) - 8
            and 0 < count <= 8192 and not styles and not style_start
            and flags & ~0x101 == 0 and 28 + 4 * count == start < size)

    work = _SPLIT_AXML_WORK

    def charge(amount: int) -> None:
        nonlocal work
        work -= amount
        require(work >= 0)

    pool_end = 8 + size
    lengths: list[int] = []
    utf8 = bool(flags & 0x100)
    unit = 1 if utf8 else 2

    def length_at(pos: int) -> tuple[int, int]:
        # Androguard reads both units even for a short length prefix.
        require(pos + 2 * unit <= pool_end)
        value = int.from_bytes(raw[pos:pos + unit], "little")
        pos += unit
        high = 1 << (unit * 8 - 1)
        if value & high:
            upper = value ^ high
            # Android packs the UTF-8 high bits at shift 7. Androguard
            # shifts by 8. Accept only lengths both will interpret alike.
            require(not utf8 or upper == 0)
            value = (upper << (8 * unit)) | int.from_bytes(raw[pos:pos + unit], "little")
            pos += unit
            require(value >= high)
        return value, pos

    for index in range(count):
        offset, = struct.unpack_from("<I", raw, 36 + index * 4)
        length, pos = length_at(8 + start + offset)
        encoded, pos = length_at(pos) if utf8 else (length * 2, pos)
        end = pos + encoded
        require(length <= 4096 and encoded <= 16384 and end + unit <= pool_end
                and raw[end:end + unit] == bytes(unit))
        charge(encoded + 16)
        try:
            decoded = raw[pos:end].decode("utf-8" if utf8 else "utf-16-le")
        except UnicodeError as exc:
            raise ApkParseError("Invalid split manifest string encoding.") from exc
        require(sum(1 + (ord(char) > 0xFFFF) for char in decoded) == length and "\0" not in decoded)
        lengths.append(encoded + 16)

    def ref(index: int, *, optional: bool = False) -> int:
        if optional and index == _AXML_ABSENT:
            return 0
        require(index < count)
        cost = lengths[index]
        charge(cost)
        return cost

    pos = pool_end
    nodes: list[tuple[int, int]] = []
    namespaces: list[tuple[int, int, int, int]] = []
    root_seen = False
    chunks = 0
    while pos < len(raw):
        chunks += 1
        require(chunks <= 8192 and len(raw) - pos >= 8)
        kind, header, size = struct.unpack_from("<HHI", raw, pos)
        require(header <= size <= len(raw) - pos and size % 4 == 0)
        if kind == 0x0180:
            require(pos == pool_end and header == 8 and (size - 8) // 4 <= count)
        else:
            require(header == 16 and size >= 24)
            comment, = struct.unpack_from("<I", raw, pos + 12)
            ref(comment, optional=True)
            first, second = struct.unpack_from("<II", raw, pos + 16)
            if kind in {0x0100, 0x0101}:
                require(size == 24)
                ns_cost = ref(first, optional=True) + ref(second)
                if kind == 0x0100:
                    require(len(namespaces) < 16)
                    namespaces.append((first, second, len(nodes), ns_cost))
                else:
                    require(bool(namespaces) and namespaces[-1][:3] == (first, second, len(nodes)))
                    namespaces.pop()
            elif kind in {_RES_XML_START_ELEMENT, 0x0103}:
                ref(first, optional=True)
                ref(second)
                if kind == _RES_XML_START_ELEMENT:
                    require(size >= 36 and len(nodes) < 64 and (bool(nodes) or not root_seen))
                    offset, stride, attrs, id_idx, class_idx, style_idx = struct.unpack_from("<6H", raw, pos + 24)
                    require(offset == stride == 20 and attrs <= 128 and size == 36 + attrs * 20
                            and max(id_idx, class_idx, style_idx) <= attrs)
                    ns_work = sum(item[3] for item in namespaces)
                    charge(ns_work * (1 + attrs) + 64)
                    for index in range(attrs):
                        ns, name, value, width, reserved, dtype, data = struct.unpack_from(
                            "<IIIHBBI", raw, pos + 36 + index * 20,
                        )
                        require(width == 8 and reserved == 0)
                        ref(ns, optional=True)
                        ref(name)
                        ref(value, optional=True)
                        if dtype == 3:
                            ref(data)
                    nodes.append((first, second))
                    root_seen = True
                else:
                    require(size == 24 and bool(nodes) and nodes[-1] == (first, second))
                    nodes.pop()
            else:
                # Compiled manifests do not need text nodes or extension chunks.
                require(False)
        pos += size
    require(root_seen and not nodes and not namespaces)


def _split_identity_attributes(raw: bytes) -> dict[str, tuple[int, int | str]]:
    """Read root identity before the XML projection can collapse attributes."""
    from androguard.core.axml import AXMLParser

    parser = AXMLParser(raw)
    absent = 0xFFFFFFFF
    if (not parser.is_valid() or len(raw) < 8
            or struct.unpack_from("<HHI", raw) != (_AXML_TYPE, 8, len(raw))):
        raise ApkParseError("Invalid split Android manifest header.")

    def string(index: int) -> str:
        if index >= len(parser.sb):
            raise ApkParseError("Invalid split manifest string reference.")
        return parser.sb[index]

    pos = 8
    while pos + 8 <= len(raw):
        chunk, header, size = struct.unpack_from("<HHI", raw, pos)
        if not 8 <= header <= size <= len(raw) - pos:
            break
        if chunk == _RES_XML_START_ELEMENT:
            if header != 16 or size < 36:
                break
            ns, tag, offset, stride, count = struct.unpack_from("<IIHHH", raw, pos + header)
            if ns != absent or string(tag) != "manifest" or offset != 20 or stride != 20:
                break
            first = pos + header + offset
            if first + stride * count > pos + size:
                break
            values: dict[str, tuple[int, int | str]] = {}
            for index in range(count):
                ns, name_idx, raw_idx, value_size, reserved, kind, data = struct.unpack_from(
                    "<IIIHBBI", raw, first + stride * index,
                )
                name = string(name_idx)
                if name not in {"package", "split", "versionCode", "versionCodeMajor"}:
                    continue
                is_string = name in {"package", "split"}
                ns_ok = ns == absent if is_string else ns != absent and string(ns) == _ANDROID_NS[1:-1]
                if not ns_ok or name in values or value_size != 8 or reserved:
                    raise ApkParseError("Split manifest identity attribute is ambiguous or malformed.")
                if is_string and kind == 0x03:
                    value = string(data)
                    if raw_idx != absent and string(raw_idx) != value:
                        raise ApkParseError("Split manifest identity string values disagree.")
                    values[name] = (kind, value)
                elif not is_string and kind in {0x10, 0x11}:
                    values[name] = (kind, data)
                else:
                    raise ApkParseError("Split manifest identity attribute has an invalid type.")
            return values
        pos += size
    raise ApkParseError("Invalid split Android manifest root.")


def _split_manifest(raw: bytes) -> tuple[Any, str, str, tuple[str, str]]:
    from androguard.core.axml import AXMLPrinter, format_value

    _preflight_split_manifest(raw)
    identity = _split_identity_attributes(raw)
    printer = AXMLPrinter(raw)
    root = printer.get_xml_obj()
    if not printer.is_valid() or printer.is_packed() or root is None or root.tag != "manifest":
        raise ApkParseError("Invalid split Android manifest.")
    package = root.get("package", "")
    split_id = root.get("split", "")
    version: list[str] = []
    for name in ("versionCode", "versionCodeMajor"):
        projected = root.get(_ANDROID_NS + name)
        if name not in identity and name == "versionCodeMajor" and projected is None:
            version.append("0")
            continue
        kind, data = identity.get(name, (0, ""))
        if not isinstance(data, int) or format_value(kind, data) != projected:
            raise ApkParseError("Split manifest version identity could not be established.")
        version.append(str(data))
    if (not _looks_like_package(package) or identity.get("package") != (0x03, package)
            or ("split" in identity) != ("split" in root.attrib)
            or ("split" in identity and (identity["split"] != (0x03, split_id)
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", split_id)))):
        raise ApkParseError("Split package or split ID could not be established.")
    return root, package, split_id, (version[0], version[1])


def _split_static_manifest(splits: list[_VerifiedSplit], package: str) -> tuple[str, list[str], ComponentSet]:
    from copy import deepcopy

    import lxml.etree as etree

    base = deepcopy(splits[0].manifest)
    application = base.find("application")
    component_types = {"activity": "activities", "activity-alias": "activities", "service": "services",
                       "receiver": "receivers", "provider": "providers"}
    components: dict[tuple[str, str], bool] = {}
    permissions: set[str] = set()
    for split in splits:
        root = split.manifest
        for node in root:
            if node.tag in {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}:
                name = node.get(_ANDROID_NS + "name")
                if name:
                    permissions.add(name)
                if split.split_id:
                    base.append(deepcopy(node))
        for app in root.findall("application"):
            for node in app:
                if node.tag in component_types:
                    name = node.get(_ANDROID_NS + "name")
                    if name:
                        key = (node.tag, _resolve_name(name, package))
                        exported = node.get(_ANDROID_NS + "exported")
                        declared = (exported == "true" if exported in {"true", "false"}
                                    else node.find("intent-filter") is not None)
                        components[key] = components.get(key, False) or declared
                if split.split_id:
                    if application is None:
                        application = etree.SubElement(base, "application")
                    application.append(deepcopy(node))
    result = ComponentSet()
    for (kind, name), exported in sorted(components.items()):
        getattr(result, component_types[kind]).append(Component(name=name, kind=kind, exported=exported))
    return etree.tostring(base, encoding="unicode"), sorted(permissions), result


def _load_split_bundle(path: Path, config: AnalysisConfig) -> SnapshotContext:
    from fxapk.core.evidence_archive import ArchiveError, BoundedApkZip, Limits, _key
    from fxapk.core.snapshot import SnapshotContext

    deadline = time.monotonic() + 90
    try:
        payloads, sample_digest, kind = _split_payloads(path, deadline)
        # Parse only central/local ZIP layout before invoking the external verifier.
        inspected: dict[str, BoundedApkZip] = {}
        entries, total, dex_count, dex_bytes = 0, 0, 0, 0
        for name, raw in payloads.items():
            archive = BoundedApkZip(raw, Limits(
                archive_bytes=_SPLIT_APK_BYTES, total_bytes=_SPLIT_TOTAL_BYTES,
                member_bytes=_SPLIT_APK_BYTES, members=_SPLIT_ENTRY_LIMIT, metadata_bytes=2 * 1024**2,
            ), deadline)
            entries += archive.member_count
            total += archive.total_bytes
            dex_sizes = [item.file_size for member, item in archive.files.items() if _is_dex_entry_name(member)]
            dex_count += len(dex_sizes)
            dex_bytes += sum(dex_sizes)
            if (entries > _SPLIT_ENTRY_LIMIT or total > _SPLIT_TOTAL_BYTES or dex_count > _DEX_COUNT_LIMIT
                    or dex_bytes > _DEX_TOTAL_LIMIT_BYTES or max(dex_sizes, default=0) > _DEX_SINGLE_LIMIT_BYTES):
                raise ApkParseError("Split aggregate ZIP or DEX budget exceeded.")
            inspected[name] = archive

        command = tools.resolve_apksigner()
        if command is None:
            raise ApkParseError("Static split verification requires apksigner on PATH.")
        baseline = hiddenapi_flags_snapshot()
        _silence_androguard_logging()
        _install_axml_nsmap_shim()
        from androguard.core.apk import APK
        from androguard.core.dex import DEX

        splits: list[_VerifiedSplit] = []
        expected: tuple[str, tuple[str, str], str] | None = None
        signer_schemes: list[str] = []
        certs: list[CertInfo] = []
        split_ids: set[str] = set()
        for name, archive in inspected.items():
            raw = payloads[name]
            # Validate the actual expanded spans before passing any bytes to
            # apksigner. The checked members are reused for the merged view.
            checked = {member: archive.read(
                member, _SPLIT_MANIFEST_BYTES if member == "AndroidManifest.xml" else _SPLIT_APK_BYTES,
            ) for member in sorted(archive.files)}
            root, package, split_id, version = _split_manifest(checked["AndroidManifest.xml"])
            fd, filename = tempfile.mkstemp(prefix="fxapk-split-", suffix=".apk")
            apk_file = Path(filename)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(raw)
                signer, schemes = _verified_split_signer(command, apk_file, deadline)
            finally:
                apk_file.unlink(missing_ok=True)
            identity = (package, version, signer)
            if expected is not None and expected != identity:
                raise ApkParseError("Split package, version, or verified signer does not match.")
            if _key(split_id) in split_ids:
                raise ApkParseError("Split set is ambiguous: duplicate split ID or multiple bases.")
            split_ids.add(_key(split_id))
            expected = identity
            # Reject newer schemes even when an older verifier omits them.
            parsed = APK(cast(Any, raw), raw=True, skip_analysis=True)
            if parsed.is_signed_v31() or (parsed.is_signed_v3() and "v3" not in schemes):
                raise ApkParseError("Split signer uses a scheme that could not be verified consistently.")
            if "v3" in schemes:
                _require_unrotated_v3(parsed)
            if not split_id:
                matches = [cert for cert in parsed.get_certificates_v2() if cert.sha256.hex() == signer]
                if not matches:
                    raise ApkParseError("Verified base certificate could not be read.")
                certs = [ApkContext._to_certinfo(matches[0], schemes)]
            signer_schemes = sorted(set(schemes) if not signer_schemes else set(signer_schemes) & set(schemes))
            splits.append(_VerifiedSplit(split_id, name, hashlib.sha256(raw).hexdigest(), root, checked))
        if expected is None or "" not in split_ids:
            raise ApkParseError("Split set requires exactly one base manifest.")

        splits.sort(key=lambda split: split.split_id)
        package, _, signer = expected
        if not sample_digest:
            # Domain-separated digest of the directory's canonical split inventory.
            digest = hashlib.sha256(b"fxapk-split-directory-v1\0")
            for split in splits:
                digest.update(split.path.encode("utf-8") + b"\0" + bytes.fromhex(split.sha256))
            sample_digest = digest.hexdigest()
        files: dict[str, bytes] = {}
        file_sources: dict[str, dict[str, str]] = {}
        claimed: set[str] = set()
        claimed_parents: set[str] = set()
        dex_sources: list[tuple[Any, dict[str, Any]]] = []
        failures: list[dict[str, str]] = []
        from fxapk.core.dex_string_deobf import DeobfBudget, merge_deobf_stats

        split_deobf_budget = DeobfBudget()
        split_deobf_records: list[DexStringRecord] = []
        split_deobf_stats: dict[str, Any] = {}
        for split in splits:
            for name, data in split.files.items():
                if _key(name.split("/", 1)[0]) == _key(_SPLIT_PREFIX):
                    raise ApkParseError("Split member uses the reserved merged-view namespace.")
                path_key = _key(name)
                parts = name.split("/")
                parents = [_key("/".join(parts[:i])) for i in range(1, len(parts))]
                # Keep base paths canonical. Preserve alternate bytes at a
                # stable, split-qualified path instead of overwriting an entry.
                conflict = path_key in claimed or path_key in claimed_parents or any(
                    parent in claimed for parent in parents
                )
                if split.split_id and (conflict or _is_dex_entry_name(name)):
                    view = f"{_SPLIT_PREFIX}/{split.split_id}/{name}"
                else:
                    view = name
                    claimed.add(path_key)
                    claimed_parents.update(parents)
                files[view] = data
                source = {"split_id": split.split_id, "split_member_path": name, "split_sha256": split.sha256}
                file_sources[view] = source
                if _is_dex_entry_name(name):
                    dex_hash = hashlib.sha256(data).hexdigest()
                    try:
                        dex = DEX(data)
                    except Exception as exc:  # noqa: BLE001 - same degradation as regular APK
                        logger.debug("Split DEX parser rejected a member (%s)", type(exc).__name__)
                        failures.append({"path": view, "sha256": dex_hash, "error_type": type(exc).__name__, **source})
                    else:
                        dex_provenance = {
                            "sample_sha256": sample_digest, "source_kind": "main",
                            "member_path": view, "member_sha256": dex_hash,
                            "member_resolution": "split-member", "extractor": "androguard-string-data-v1",
                            **source,
                        }
                        dex_sources.append((dex, dex_provenance))
                        d_recs, d_stats = _run_dex_string_deobf(
                            data, view, split_deobf_budget, base_provenance=dex_provenance,
                        )
                        if d_recs:
                            split_deobf_records.extend(d_recs)
                        merge_deobf_stats(split_deobf_stats, d_stats)
        split_limits = DecodeLimits()
        records, decode_report = collect_dex_records(dex_sources, split_limits)
        records, decode_report = _merge_deobf_records(
            records,
            decode_report,
            split_deobf_records,
            split_limits,
            stats=split_deobf_stats,
        )
        manifest, permissions, components = _split_static_manifest(splits, package)
        file_list = sorted(files)
        ctx = SnapshotContext(
            package_name=package, manifest_xml=manifest, platform="android", config=config,
            apk_path="", extra_dex_paths=[], jadx_cache_root=None, jadx_baseline_index=None,
            permissions=permissions, components=components, dex_strings=(), records=records,
            file_list=file_list, native_libs=[name for name in file_list if name.endswith(".so")],
            certificates=certs, files=files,
            declared_sizes={name: len(data) for name, data in files.items()},
            sample_sha256=sample_digest, dex_available=bool(dex_sources), dex_decode_report=decode_report,
            main_dex_report={
                "requested": dex_count, "loaded": len(dex_sources), "failed": len(failures),
                "enumeration_failed": False, "duplicate_names": False,
                "complete": not failures, "failure_samples": failures[:_MAX_EXTRA_DEX_FAILURE_SAMPLES],
                "split_bundle": {
                    "input_kind": kind, "outer_metadata_used_for_identity": False,
                    "manifest_view": "static_declarations_not_install_merge",
                    "verified_signer_sha256": signer, "common_signature_schemes": signer_schemes,
                    "verified_min_sdk": 24,
                    "file_sources": file_sources,
                    "members": [{"split_id": split.split_id, "path": split.path, "sha256": split.sha256}
                                for split in splits],
                },
            },
        )
        # The isolated worker consumes these same loader attributes before IPC.
        setattr(ctx, "_declared_sizes", ctx.declared_sizes)
        setattr(ctx, "hiddenapi_flags_baseline", baseline)
        return ctx
    except ApkParseError:
        raise
    except Exception as exc:  # noqa: BLE001 - normalize untrusted ZIP, AXML and verifier errors
        diagnostic = exc.code if isinstance(exc, ArchiveError) else type(exc).__name__
        raise ApkParseError(f"Static split input rejected ({diagnostic}).") from exc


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
    # androguard 的 import 只允许出现在本文件。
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
