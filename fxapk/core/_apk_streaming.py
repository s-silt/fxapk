"""固定流读取、分块哈希与有界解压（自 ``fxapk.core.apk`` 拆出；上限常量运行期经门面读取）。"""

from __future__ import annotations

import importlib
import hashlib
import io
import logging
import stat
import struct
import sys
import weakref
import zipfile
import zlib
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, BinaryIO, NoReturn, cast
from fxapk.core.redact import safe_exception_diagnostic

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
        return max(self.logical_bytes, self.decode_bytes) >= _facade()._OTHER_TOTAL_LIMIT_BYTES

    def admit(self, data: bytes | None, decoded: int, *, denied: bool = False) -> bool:
        count = 0 if data is None else len(data)
        if (denied or self.logical_bytes + count > _facade()._OTHER_TOTAL_LIMIT_BYTES
                or self.decode_bytes + max(count, decoded) > _facade()._OTHER_TOTAL_LIMIT_BYTES):
            self.decode_bytes = _facade()._OTHER_TOTAL_LIMIT_BYTES
            return False
        self.logical_bytes += count
        self.decode_bytes += max(count, decoded)
        return True


@contextmanager
def _analyzer_file_read_scope() -> Iterator[None]:
    token = _facade()._ANALYZER_RESOURCE_BUDGET.set(_AnalyzerResourceBudget())
    try:
        yield
    finally:
        _facade()._ANALYZER_RESOURCE_BUDGET.reset(token)


def _active_resource_budget(path: str) -> _AnalyzerResourceBudget | None:
    # Main DEX uses a separate compatibility and size policy.
    return None if _facade()._is_dex_entry_name(path) else _facade()._ANALYZER_RESOURCE_BUDGET.get()


@dataclass
class _MemberReadCap:
    """Opt-in per-member decode cap set by ``_read_member_bounded``; ``hit`` marks it tripped.

    ``used`` accumulates decoded output across every attempt for this member (including
    failed attempts before a fallback), so a fallback never regains the full ``limit``.
    """

    limit: int
    hit: bool = False
    used: int = 0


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
    token = _facade()._MEMBER_READ_CAP.set(cell)
    try:
        data = ctx.read_file(path)
    finally:
        _facade()._MEMBER_READ_CAP.reset(token)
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
    token = _facade()._other_extract_total_bytes.set(start)
    try:
        yield work
    finally:
        work.bytes_used = max(0, (_facade()._other_extract_total_bytes.get() or 0) - start)
        _facade()._other_extract_total_bytes.reset(token)


def _bounded_extract_file_based_on_header_info(
    apk_file: BinaryIO,
    local_header_info: Mapping[str, Any],
    central_directory_info: Mapping[str, Any],
) -> tuple[bytes, str]:
    """按 apkInspector 原分支提取条目，但按实际解压产出施加单文件硬上限。"""

    raw_entry = central_directory_info.get("filename")
    entry = raw_entry if isinstance(raw_entry, str) else None
    is_dex = entry is not None and _facade()._is_dex_entry_name(entry)

    def _attempt_cap() -> tuple[int, bool]:
        # The fallback is a new decoding attempt, not another chance to spend
        # the original remaining allowance. Returns (cap, bound_by_member_cap).
        charged = None if is_dex else _facade()._other_extract_total_bytes.get()
        if charged is None:
            cap = _facade()._MAX_DECOMPRESSED_FILE_BYTES
        else:
            remaining = _facade()._OTHER_TOTAL_LIMIT_BYTES - charged
            if remaining <= 0:
                raise ZipEntryTooLargeError(entry, _facade()._OTHER_TOTAL_LIMIT_BYTES, resource_budget=True)
            cap = min(_facade()._MAX_DECOMPRESSED_FILE_BYTES, remaining)
        member = None if is_dex else _facade()._MEMBER_READ_CAP.get()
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
        member = _facade()._MEMBER_READ_CAP.get()
        if member is not None:
            member.used += nbytes
        current = _facade()._other_extract_total_bytes.get()
        if current is None:
            return
        actual_total = current + nbytes
        _facade()._other_extract_total_bytes.set(actual_total)
        if actual_total > _facade()._OTHER_TOTAL_LIMIT_BYTES:
            logger.warning(
                "apkInspector 有界解压拒绝（聚合）：非 DEX 条目实际解压累计 %d 字节 > %d 上限（末条 %s）",
                actual_total,
                _facade()._OTHER_TOTAL_LIMIT_BYTES,
                entry if entry is not None else "<未知条目>",
            )
            raise ZipEntryTooLargeError(entry, _facade()._OTHER_TOTAL_LIMIT_BYTES, resource_budget=True)

    def _raise_too_large(indicator: str, cap: int, member_bound: bool) -> NoReturn:
        logger.warning(
            "apkInspector 有界解压拒绝（疑 zip 炸弹）：条目 %s 实际产出超 %d 字节上限（%s）",
            entry if entry is not None else "<未知条目>",
            cap,
            indicator,
        )
        member = None if is_dex else _facade()._MEMBER_READ_CAP.get()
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
                want = _facade()._INFLATE_CHUNK_BYTES if left is None else min(left, _facade()._INFLATE_CHUNK_BYTES)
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
        previous_total = _facade()._dex_extract_total_bytes.get()
        if previous_total is not None:
            # Level 2.5：对 classes*.dex 的实际解压产出跨条目累计。声明可低报骗过
            # Level 1，但每条真实膨胀都会计入这里；单条不超限、总量超限仍拒绝。
            actual_total = previous_total + len(extracted_data)
            _facade()._dex_extract_total_bytes.set(actual_total)
        else:
            actual_total = None
        if actual_total is not None and actual_total > _facade()._DEX_TOTAL_LIMIT_BYTES:
            logger.warning(
                "apkInspector 有界解压拒绝（聚合）：classes*.dex 实际解压累计 %d 字节 > %d 上限（末条 %s）",
                actual_total, _facade()._DEX_TOTAL_LIMIT_BYTES, entry,
            )
            raise ZipEntryTooLargeError(entry, _facade()._DEX_TOTAL_LIMIT_BYTES)
    return extracted_data, indicator


def _install_bounded_zip_extract_shim() -> None:
    """幂等安装 apkInspector 实际解压产出上限。

    现有 Level 1 闸信任 ZIP 中央目录声明的解压后大小，能快速拒绝明显超限条目，
    但无法约束 apkInspector 根据 local header 读取后由 DEFLATE 实际产生的字节数。
    本 Level 2 闸直接按实际产出封顶，阻止伪造声明大小的 zip 炸弹在内存中膨胀。

    apkInspector.headers 按名导入了解压函数，因此同时替换 headers 与 extract
    模块中的名字。安装失败时记录异常并恢复原行为，不阻塞 APK 加载。
    """

    if _facade()._ZIP_EXTRACT_PATCHED:
        return

    try:
        import apkInspector.extract as _x
        import apkInspector.headers as _h

        original_headers_extract = _h.extract_file_based_on_header_info
        original_extract_extract = _x.extract_file_based_on_header_info

        try:
            _h.extract_file_based_on_header_info = _facade()._bounded_extract_file_based_on_header_info
            _x.extract_file_based_on_header_info = _facade()._bounded_extract_file_based_on_header_info
        except Exception:
            # 防止只替换成功一个模块时留下半安装状态。
            _h.extract_file_based_on_header_info = original_headers_extract
            _x.extract_file_based_on_header_info = original_extract_extract
            raise

        _facade()._ZIP_EXTRACT_PATCHED = True
    except Exception:  # noqa: BLE001 - 安装失败记录后回退，不阻塞既有加载路径
        logger.exception(
            "安装 apkInspector 有界解压 shim 失败，"
            "回退原行为（伪造声明大小的 zip 炸弹可能仍触发无界解压）"
        )


class ApkInputChangedError(RuntimeError):
    """Raised when the backing APK bytes mutate after the acquisition digest was computed."""


def _read_exact_fd(fd: int, pos: int, n: int) -> bytes:
    """Read up to *n* bytes from *fd* at *pos* without altering the kernel file offset."""
    pread_fn = getattr(_facade().os, "pread", None)
    if callable(pread_fn):
        buf = bytearray()
        while len(buf) < n:
            part = cast(bytes, pread_fn(fd, n - len(buf), pos + len(buf)))
            if not part:
                break
            buf.extend(part)
        return bytes(buf)
    saved_pos = _facade().os.lseek(fd, 0, _facade().os.SEEK_CUR)
    try:
        _facade().os.lseek(fd, pos, _facade().os.SEEK_SET)
        buf = bytearray()
        while len(buf) < n:
            part = _facade().os.read(fd, n - len(buf))
            if not part:
                break
            buf.extend(part)
        return bytes(buf)
    finally:
        _facade().os.lseek(fd, saved_pos, _facade().os.SEEK_SET)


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
            fd = msvcrt.open_osfhandle(int(handle), _facade().os.O_RDONLY)
        except OSError:
            k32.CloseHandle(handle)
            raise
        try:
            return cast(BinaryIO, _facade().os.fdopen(fd, "rb", buffering=buffering))
        except OSError:
            _facade().os.close(fd)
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
            chunk = _read_stream_exact_up_to(fh, _facade()._PINNED_CHUNK_BYTES)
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
            self._fh: BinaryIO | None = _facade()._open_shared_readonly(filename)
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
                raw_pos = _facade().os.lseek(fd, 0, _facade().os.SEEK_CUR)
                fst = _facade().os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_size != self._verified_file_size:
                    raise ApkInputChangedError("APK file size changed after acquisition digest")
                if self._verified_file_size == 0 or start == end:
                    return
                if start < 0 or end < start or end > self._verified_file_size:
                    raise ApkInputChangedError("APK verification span out of bounds")
                first_chunk = start // _facade()._PINNED_CHUNK_BYTES
                last_chunk = (end - 1) // _facade()._PINNED_CHUNK_BYTES
                if last_chunk >= len(self._chunk_hashes):
                    raise ApkInputChangedError("APK chunk index out of bounds")
                for cidx in range(first_chunk, last_chunk + 1):
                    chunk_start = cidx * _facade()._PINNED_CHUNK_BYTES
                    expected_len = min(_facade()._PINNED_CHUNK_BYTES, self._verified_file_size - chunk_start)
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
                        _facade().os.lseek(fd, raw_pos, _facade().os.SEEK_SET)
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
                raw_pos = _facade().os.lseek(fd, 0, _facade().os.SEEK_CUR)
                fst = _facade().os.fstat(fd)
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
                        _facade().os.lseek(fd, raw_pos, _facade().os.SEEK_SET)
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
                            nsmap_sanitizer=_facade()._sanitize_nsmap,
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
                candidates = _facade()._manifest_stream_candidates(fh, cd_entry, lh_entry, total_len)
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
                            nsmap_sanitizer=_facade()._sanitize_nsmap,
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
                use_stream = declared_size > _facade()._BLOATED_MANIFEST_STREAM_THRESHOLD
                manifest_data: bytes | None = None

                if not use_stream:
                    # Probe actual inflated size up to 2 MiB + 1 so under-declared bloated
                    # manifests never inflate 100+ MiB into RAM before streaming kicks in.
                    # When global _MAX_DECOMPRESSED_FILE_BYTES is tighter than the streaming
                    # threshold, route directly to the bounded extractor so zip-bomb limits
                    # fire deterministically without bypassing _MAX_DECOMPRESSED_FILE_BYTES.
                    fh = self.get_pinned_stream()
                    if fh is not None and _facade()._MAX_DECOMPRESSED_FILE_BYTES > _facade()._BLOATED_MANIFEST_STREAM_THRESHOLD:
                        prev = fh.tell()
                        try:
                            self._verify_member_span_on_fh(i)
                            with zipfile.ZipFile(fh, "r") as zf:
                                info = zf.getinfo(i)
                                if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                                    with zf.open(info, "r") as mfp:
                                        probe = mfp.read(_facade()._BLOATED_MANIFEST_STREAM_THRESHOLD + 1)
                                        decomp = getattr(mfp, "_decompressor", None)
                                        if (
                                            len(probe) <= _facade()._BLOATED_MANIFEST_STREAM_THRESHOLD
                                            and info.compress_type == zipfile.ZIP_DEFLATED
                                            and decomp is not None
                                            and getattr(decomp, "eof", True) is False
                                        ):
                                            raise zipfile.BadZipFile("truncated deflate stream")
                                    self._verify_member_span_on_fh(i)
                                    if len(probe) > _facade()._BLOATED_MANIFEST_STREAM_THRESHOLD:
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
                        cap_token = _facade()._MEMBER_READ_CAP.set(
                            _MemberReadCap(_facade()._BLOATED_MANIFEST_STREAM_THRESHOLD)
                        )
                        try:
                            if fh is not None:
                                prev_fb = fh.tell()
                                try:
                                    self._verify_member_span_on_fh(i)
                                    manifest_data, _ind = _facade()._bounded_extract_file_based_on_header_info(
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
                                and len(manifest_data) > _facade()._BLOATED_MANIFEST_STREAM_THRESHOLD
                            ):
                                manifest_data = None
                                use_stream = True
                        except ApkInputChangedError:
                            raise
                        except ZipEntryTooLargeError:
                            if _facade()._MAX_DECOMPRESSED_FILE_BYTES <= _facade()._BLOATED_MANIFEST_STREAM_THRESHOLD:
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
                            _facade()._MEMBER_READ_CAP.reset(cap_token)

                if use_stream:
                    root = self._stream_manifest_etree()
                    if root is not None:
                        self.axml[i] = _facade()._StreamedAXMLAdapter(root)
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
                                nsmap_sanitizer=_facade()._sanitize_nsmap,
                            )
                            if root is not None and root.tag == "manifest":
                                self.axml[i] = _facade()._StreamedAXMLAdapter(root)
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
                            self.axml[i] = _facade()._StreamedAXMLAdapter(root)
                            self.xml[i] = root
                            self._populate_from_manifest_root(i)

            self.permission_module = androconf.load_api_specific_resource_module(
                "aosp_permissions", self.get_target_sdk_version()
            )
            self.permission_module_min_sdk = androconf.load_api_specific_resource_module(
                "aosp_permissions", self.get_min_sdk_version()
            )

    return _StreamingAPK(path)
