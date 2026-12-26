"""AndroidManifest 包名判定、AXML 流式读取与 androguard nsmap 净化（自 ``fxapk.core.apk`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
import re
import struct
import zipfile
from functools import lru_cache
from typing import TYPE_CHECKING, Any, BinaryIO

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
    limit = min(_facade()._MAX_DECOMPRESSED_FILE_BYTES, _facade()._MAX_MANIFEST_XML_BYTES)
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


def _install_axml_nsmap_shim() -> None:
    """幂等 monkeypatch androguard AXML 命名空间处理，使其返回净化映射。

    把原 property 取到的 {prefix: uri} 过 :func:`_sanitize_nsmap` 后再返回，让被加固壳投毒
    的非法 namespace URI/前缀在抵达 ``etree.Element`` 前被剔除；同时把坏 namespace URI 从
    tag / attribute name 的 ``{uri}name`` 拼接路径上剔除，避免 APK() 构造期崩溃。

    幂等：用模块级标记 ``_AXML_NSMAP_PATCHED`` 防重复包裹（否则多次 load_apk 会把 property
    层层套娃）。安装失败时 ``logging.exception`` 如实记录后回退原行为（不 swallow、不裸 pass）。
    androguard 的 import 只允许出现在 ``fxapk/core/apk.py`` 与同目录的 ``_apk_*.py``。
    """
    if _facade()._AXML_NSMAP_PATCHED:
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
        _facade()._AXML_NSMAP_PATCHED = True
    except Exception:  # noqa: BLE001 - 装 shim 失败要如实记录后回退原行为，不阻塞加载
        logger.exception("安装 AXML nsmap 净化 shim 失败，回退原行为（坏命名空间可能仍致解析失败）")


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
