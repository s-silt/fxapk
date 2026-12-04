"""fxapk.core.atomic — 主证据文件的原子写。

回灌层（pcap_ingest / probe_ingest）把带外线索合并进 report.json 时，若在 ``write_text``
中途（序列化后半程、磁盘满、进程被杀）失败，直接覆写会把主证据文件留成**半截坏 JSON**——
下一次读取即崩、取证链断裂。本模块提供 :func:`atomic_write_text`：同目录写临时文件
（带 pid+uuid 后缀，避免多进程互踩）→ ``os.replace`` 原子替换；以及
:func:`atomic_create_bytes`：完整临时文件 → 原子 no-replace 发布。写失败时抛出，让调用方
（回灌层已有 try/except + logging）能感知失败并保底 return 0；**关键不变式：无论成功或失败，
目标文件要么是旧内容完整、要么是新内容完整，绝不留半截。**

设计对齐 ``fxapk/dynamic/ledger.py`` 的原子落盘习惯。
"""

from __future__ import annotations

from collections.abc import Callable
import errno
import logging
import os
from pathlib import Path
import stat
import time
from typing import BinaryIO, TextIO
from uuid import uuid4

logger = logging.getLogger(__name__)

_PRIVATE_FILE_MODE = 0o600
_PRIVATE_DIRECTORY_MODE = 0o700
_WINDOWS_REPLACE_RETRIES = 8
_CREATE_TEMP_ATTEMPTS = 16
_LINK_UNAVAILABLE_ERRNOS = frozenset(
    value
    for value in (
        errno.EACCES,
        errno.EINVAL,
        errno.ENOSYS,
        errno.EPERM,
        errno.EXDEV,
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
    )
    if value is not None
)
_LINK_UNAVAILABLE_WINERRORS = frozenset({1, 5, 17, 50})
_WINDOWS_DESTINATION_EXISTS = frozenset({80, 183})


class AtomicCreateUnsupportedError(OSError):
    """The filesystem has no safe atomic create-if-absent publication primitive."""


def _link_unavailable(exc: OSError) -> bool:
    return exc.errno in _LINK_UNAVAILABLE_ERRNOS or getattr(exc, "winerror", None) in (
        _LINK_UNAVAILABLE_WINERRORS
    )


def _destination_exists(exc: OSError) -> bool:
    return isinstance(exc, FileExistsError) or getattr(exc, "winerror", None) in (
        _WINDOWS_DESTINATION_EXISTS
    )


def _ensure_private_directory(directory: Path) -> None:
    """Create every missing directory with a restrictive creation mode.

    On POSIX, each missing path component is created with mode ``0o700``.  The
    process umask may remove additional owner permissions, but can never add
    group or other permissions.  Existing directories are deliberately left
    unchanged: silently chmodding a shared case directory would be a separate
    and potentially disruptive policy change.

    ``Path.mkdir(parents=True, mode=...)`` is not used because CPython creates
    missing intermediate parents with its default mode rather than forwarding
    the requested mode to every parent.

    Windows ignores the POSIX mode argument for directory ACL construction.
    Consequently this call preserves the private-at-creation guarantee on
    POSIX only; it does not claim to isolate Windows directories from other
    accounts.  Enforcing that would require an explicit Windows security
    descriptor at creation time.
    """

    try:
        os.mkdir(directory, _PRIVATE_DIRECTORY_MODE)
    except FileNotFoundError:
        parent = directory.parent
        if parent == directory:
            raise
        _ensure_private_directory(parent)
        try:
            os.mkdir(directory, _PRIVATE_DIRECTORY_MODE)
        except FileExistsError:
            if not directory.is_dir():
                raise
    except FileExistsError:
        if not directory.is_dir():
            raise


def _allocate_private_temporary(target: Path) -> tuple[Path, int]:
    """Exclusively create a same-directory temporary file.

    On POSIX the mode applies when the inode is created, before any content is
    written or any other process can open the name with broader permissions.
    ``O_EXCL`` also prevents following an already existing temporary symlink.

    Windows does not map ``0o600`` to an owner-only ACL.  Exclusive creation
    and atomic publication still hold there, but access isolation is limited
    to whatever ACL the parent directory inherits.
    """

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for _attempt in range(_CREATE_TEMP_ATTEMPTS):
        candidate = target.with_name(
            f".{target.name}.{os.getpid()}.{uuid4().hex}.tmp"
        )
        try:
            descriptor = os.open(candidate, flags, _PRIVATE_FILE_MODE)
        except FileExistsError:
            continue
        return candidate, descriptor

    raise OSError(
        errno.EEXIST,
        f"cannot allocate unique atomic temporary file: {target}",
        target,
    )


def _write_all_fsynced(descriptor: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(descriptor, data[offset:])
        if written <= 0:
            raise OSError("atomic write made no progress")
        offset += written
    os.fsync(descriptor)


def atomic_create_bytes(path: str | os.PathLike[str], data: bytes) -> bool:
    """Atomically publish complete bytes only when ``path`` does not exist.

    The canonical target is never opened for streaming writes. Bytes are first
    written and fsynced under a unique same-directory temporary name, then
    published with an atomic no-replace primitive. A crash before publication
    can leave only that uniquely named temporary file; a crash afterwards
    leaves the complete canonical file.

    On POSIX the temporary inode is created with mode ``0o600``. Hard-link
    publication adds the canonical name to that same inode, so the target has
    the same restricted mode. Windows does not provide equivalent ACL
    isolation through this mode argument.

    Hard-link creation supplies portable no-replace publication where the
    filesystem supports it. Windows' ``os.rename`` is also no-replace (unlike
    POSIX rename), so it is a safe fallback for OneDrive/FAT/network volumes
    that reject links. Other platforms fail closed when hard links are not
    available instead of streaming partial bytes into the final path.

    Returns:
        ``True`` when this call published the file, ``False`` when the target
        already existed or another creator won the publication race.

    Raises:
        AtomicCreateUnsupportedError: no safe publication primitive exists.
        OSError: temporary allocation/write/fsync or publication failed.
    """

    target = Path(path)
    _ensure_private_directory(target.parent)
    temporary: Path | None = None
    descriptor: int | None = None
    published = False

    try:
        temporary, descriptor = _allocate_private_temporary(target)

        try:
            _write_all_fsynced(descriptor, data)

        finally:
            owned_descriptor = descriptor
            descriptor = None
            os.close(owned_descriptor)

        try:
            os.link(temporary, target)
        except OSError as exc:
            if _destination_exists(exc):
                return False
            if not _link_unavailable(exc):
                raise
            if os.name != "nt":
                raise AtomicCreateUnsupportedError(
                    f"filesystem cannot atomically create without replacing: {target}"
                ) from exc
            try:
                # CPython maps os.rename to MoveFileExW without
                # MOVEFILE_REPLACE_EXISTING: the destination check and rename
                # are one filesystem operation, so concurrent creators cannot
                # overwrite one another.
                os.rename(temporary, target)
            except OSError as rename_exc:
                if _destination_exists(rename_exc):
                    return False
                raise
        published = True

        return True
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                # Publication, when successful, already points at complete
                # fsynced bytes. A stale unique temp must not turn success
                # into a false failure or remove another writer's scratch file.
                logger.debug(
                    "[atomic] 清理 create-only 临时文件失败：%s (published=%s)",
                    temporary,
                    published,
                    exc_info=True,
                )


def _validate_single_entry_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or "\x00" in name
        or "/" in name
        or "\\" in name
        or (os.path.sep and os.path.sep in name)
        or (os.path.altsep and os.path.altsep in name)
    ):
        raise ValueError("name must be a single directory entry name")
    return name


def require_direct_windows_drive(path: str | os.PathLike[str]) -> tuple[str, list[str]]:
    """Validate a drive path and return its pinned local device spelling plus components."""
    import re

    if os.name != "nt":
        raise AtomicCreateUnsupportedError("directory pinning requires Windows")

    import ctypes
    from ctypes import wintypes

    spelling = os.fspath(path)
    if not isinstance(spelling, str) or len(spelling) > 32766:
        raise ValueError("expected a bounded Windows drive-absolute directory path")
    if re.match(r"[A-Za-z]:\\", spelling) is None or "/" in spelling:
        raise ValueError("expected a Windows drive-absolute directory path")
    tail = spelling[3:].removesuffix("\\")
    if spelling[3:] and not tail:
        raise ValueError("empty Windows directory component")
    components = tail.split("\\", 128) if tail else []
    if len(components) > 128:
        raise ValueError("too many Windows directory components")

    utf16_units = 49  # Volume GUID root, including its trailing backslash.
    for component in components:
        _validate_single_entry_name(component)
        if (
            component.endswith((" ", "."))
            or re.search(r'[\x00-\x1f<>:"|?*]', component)
            or re.fullmatch(
                r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]",
                component.split(".", 1)[0].rstrip(" "),
                re.IGNORECASE | re.ASCII,
            )
        ):
            raise ValueError("invalid Windows directory component")
        units = len(component.encode("utf-16-le")) // 2
        if units > 255:
            raise ValueError("Windows directory component is too long")
        utf16_units += units + 1
    if utf16_units > 32766:
        raise ValueError("volume GUID directory path is too long")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query_device = kernel32.QueryDosDeviceW
    query_device.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    query_device.restype = wintypes.DWORD
    mappings = ctypes.create_unicode_buffer(1024)
    length = query_device(spelling[:2].upper(), mappings, len(mappings))
    # The first string is the current mapping. Later strings are prior mappings.
    if not 0 < length <= len(mappings) or not re.fullmatch(
        r"\\Device\\HarddiskVolume[0-9]+", mappings.value
    ):
        raise AtomicCreateUnsupportedError("drive must map directly to a local hard disk volume")
    # Do not use the drive letter again: its DOS alias is mutable.
    return r"\\?\GLOBALROOT" + mappings.value + chr(92), components


class WindowsDirectoryPin:
    """A local directory identity that must not outlive the pin context."""

    __slots__ = ("path", "handle")

    def __init__(self, path: Path, handle: int) -> None:
        self.path = path
        self.handle = handle


def _windows_relative_handle(
    parent: int, name: str, *, access: int, share: int,
    directory: bool = False, create: bool = False, security_descriptor: int | None = None,
) -> int:
    """Open or create one child without resolving an ancestor path again."""
    if os.name != "nt":
        raise AtomicCreateUnsupportedError("relative Windows file handles require Windows")
    import ctypes
    from ctypes import wintypes

    entry = _validate_single_entry_name(name)
    if ":" in entry or len(entry.encode("utf-16-le")) > 510:
        raise ValueError("invalid Windows child name")

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.USHORT), ("maximum_length", wintypes.USHORT),
            ("buffer", wintypes.LPWSTR),
        ]

    class _ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.ULONG), ("root", wintypes.HANDLE),
            ("name", ctypes.POINTER(_UnicodeString)), ("attributes", wintypes.ULONG),
            ("security_descriptor", ctypes.c_void_p), ("security_quality", ctypes.c_void_p),
        ]

    class _IoStatus(ctypes.Structure):
        _fields_ = [("status_or_pointer", ctypes.c_void_p), ("information", ctypes.c_size_t)]

    buffer = ctypes.create_unicode_buffer(entry)
    byte_len = len(entry.encode("utf-16-le"))
    unicode_name = _UnicodeString(
        byte_len, byte_len + 2, ctypes.cast(buffer, wintypes.LPWSTR),
    )
    attrs = _ObjectAttributes(
        ctypes.sizeof(_ObjectAttributes), parent, ctypes.pointer(unicode_name),
        0x1040, security_descriptor, None,  # OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
    )
    io_status = _IoStatus()
    handle = wintypes.HANDLE()
    ntdll = ctypes.WinDLL("ntdll")
    nt_create = ntdll.NtCreateFile
    nt_create.argtypes = (
        ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.POINTER(_ObjectAttributes),
        ctypes.POINTER(_IoStatus), ctypes.c_void_p, wintypes.ULONG,
        wintypes.ULONG, wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
    )
    nt_create.restype = wintypes.LONG
    status = nt_create(
        ctypes.byref(handle), access | 0x00100000, ctypes.byref(attrs), ctypes.byref(io_status),
        None, 0x80 if create else 0, share, 2 if create else 1,
        0x00200020 | (1 if directory else 0x40), None, 0,
    )
    if status < 0 or not handle.value:
        to_error = ntdll.RtlNtStatusToDosError
        to_error.argtypes = (wintypes.LONG,)
        to_error.restype = wintypes.ULONG
        raise ctypes.WinError(to_error(status))
    return int(handle.value)


def pin_windows_directory(
    path: str | os.PathLike[str] | WindowsDirectoryPin, *, descendants: tuple[str, ...] = (),
    leaf_budget: str | None = None, read_control: bool = False,
):
    """Hold a local volume and each child directory by its verified handle."""
    import re
    from collections.abc import Iterator
    from contextlib import ExitStack, contextmanager
    from pathlib import Path

    @contextmanager
    def _context() -> Iterator[WindowsDirectoryPin]:
        if os.name != 'nt':
            raise AtomicCreateUnsupportedError("directory pinning requires Windows")
        if isinstance(path, WindowsDirectoryPin):
            drive_root, components = "", list(descendants)
        else:
            drive_root, components = require_direct_windows_drive(path)
            components.extend(descendants)

        # Preflight the whole traversal, including any leaf the caller plans to
        # read, before acquiring even the first extra directory handle.
        prior_path = path.path if isinstance(path, WindowsDirectoryPin) else None
        prior_parts = prior_path.parts if prior_path is not None else ()
        leaf_parts = () if leaf_budget is None else (leaf_budget,)
        if max(0, len(prior_parts) - 1) + len(components) + len(leaf_parts) > 128:
            raise ValueError("too many Windows path components")
        units = len(str(prior_path).encode("utf-16-le")) // 2 if prior_parts else 49
        for component in (*components, *leaf_parts):
            if not 1 <= len(component) <= 255:
                raise ValueError("invalid Windows path component length")
            size = len(component.encode("utf-16-le")) // 2
            if size > 255:
                raise ValueError("Windows path component is too long")
            units += size + 1
        if units > 32766:
            raise ValueError("volume GUID path is too long")

        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = (
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        )
        create_file.restype = wintypes.HANDLE
        get_information = kernel32.GetFileInformationByHandleEx
        get_information.argtypes = (
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        )
        get_information.restype = wintypes.BOOL
        get_final_path = kernel32.GetFinalPathNameByHandleW
        get_final_path.argtypes = (
            wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
        )
        get_final_path.restype = wintypes.DWORD
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)
        close_handle.restype = wintypes.BOOL

        # Listing access participates in share enforcement; attribute-only opens do not.
        file_list_and_read_attributes = 0x81
        file_share_read_write = 3  # Child creation needs write sharing; directory delete stays denied.
        open_existing = 3
        backup_semantics = 0x02000000
        open_reparse_point = 0x00200000
        file_attribute_tag_info = 9
        directory_attribute = 0x10
        reparse_attribute = 0x400
        volume_name_guid = 1
        invalid_handle = ctypes.c_void_p(-1).value

        with ExitStack() as handles:
            def open_directory(directory: str, base_handle: int | None = None, *, access: int) -> int:
                handle = (
                    create_file(
                        directory, access, file_share_read_write, None,
                        open_existing, backup_semantics | open_reparse_point, None,
                    ) if base_handle is None else _windows_relative_handle(
                        base_handle, directory, access=access,
                        share=file_share_read_write, directory=True,
                    )
                )
                if handle is None or handle == invalid_handle:
                    raise ctypes.WinError(ctypes.get_last_error())
                handles.callback(close_handle, handle)
                information = (wintypes.DWORD * 2)()
                if not get_information(
                    handle, file_attribute_tag_info, ctypes.byref(information),
                    ctypes.sizeof(information),
                ):
                    raise ctypes.WinError(ctypes.get_last_error())
                attributes = information[0]
                if attributes & reparse_attribute:
                    raise ValueError("cannot pin a Windows reparse point")
                if not attributes & directory_attribute:
                    raise NotADirectoryError(errno.ENOTDIR, "expected a directory", directory)
                return handle

            if isinstance(path, WindowsDirectoryPin):
                current = path
            else:
                root_access = file_list_and_read_attributes | (0x20000 if read_control and not components else 0)
                root_handle = open_directory(drive_root, access=root_access)
                buffer = ctypes.create_unicode_buffer(64)
                length = get_final_path(root_handle, buffer, len(buffer), volume_name_guid)
                if not length:
                    raise ctypes.WinError(ctypes.get_last_error())
                if length >= len(buffer) or not re.fullmatch(
                    r"\\\\\?\\Volume\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\\",
                    buffer.value, re.IGNORECASE | re.ASCII,
                ):
                    raise AtomicCreateUnsupportedError("drive must resolve to a local volume GUID root")
                current = WindowsDirectoryPin(Path(buffer.value), root_handle)
            for index, component in enumerate(components):
                access = file_list_and_read_attributes | (0x20000 if read_control and index == len(components) - 1 else 0)
                child = open_directory(component, current.handle, access=access)
                current = WindowsDirectoryPin(current.path / component, child)
            yield current

    return _context()


def open_windows_leaf_read(parent: WindowsDirectoryPin, name: str):
    """Yield a binary reader under a parent held open by pin_windows_directory.

    Pass the path yielded by pin_windows_directory and keep that context
    active until this context exits. The caller determines the read bound.
    """
    import re
    from collections.abc import Iterator
    from contextlib import contextmanager

    @contextmanager
    def _context() -> Iterator[BinaryIO]:
        if os.name != "nt":
            raise AtomicCreateUnsupportedError("pinned leaf reads require Windows")

        import ctypes
        import msvcrt
        from ctypes import wintypes

        entry_name = _validate_single_entry_name(name)
        if (
            entry_name.endswith((" ", "."))
            or re.search(r'[\x00-\x1f<>:"/\\|?*]', entry_name)
            or re.fullmatch(
                r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]",
                entry_name.split(".", 1)[0].rstrip(" "),
                re.IGNORECASE | re.ASCII,
            )
            or len(entry_name) > 255
            or len(entry_name.encode("utf-16-le")) // 2 > 255
        ):
            raise ValueError("invalid Windows leaf name")

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_information = kernel32.GetFileInformationByHandleEx
        get_information.argtypes = (
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        )
        get_information.restype = wintypes.BOOL
        get_file_type = kernel32.GetFileType
        get_file_type.argtypes = (wintypes.HANDLE,)
        get_file_type.restype = wintypes.DWORD
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)
        close_handle.restype = wintypes.BOOL

        file_attribute_tag_info = 9
        directory_attribute = 0x10
        reparse_attribute = 0x400
        file_type_disk = 1
        handle = _windows_relative_handle(parent.handle, entry_name, access=0x80000000, share=1)
        try:
            information = (wintypes.DWORD * 2)()
            if not get_information(
                handle, file_attribute_tag_info, ctypes.byref(information),
                ctypes.sizeof(information),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            if information[0] & (directory_attribute | reparse_attribute):
                raise ValueError("expected a Windows leaf without directory or reparse attributes")
            if get_file_type(handle) != file_type_disk:
                raise ValueError("expected a Windows disk file")

            descriptor = msvcrt.open_osfhandle(
                handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT,
            )
        except BaseException:
            close_handle(handle)
            raise

        try:
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                yield stream
        finally:
            os.close(descriptor)

    return _context()


def _link_private_temporary_at(descriptor: int, dir_fd: int, name: str) -> None:
    """Publish an unnamed Linux temporary inode using the path documented in open(2)."""
    try:
        import ctypes

        linkat = ctypes.CDLL(None, use_errno=True).linkat
    except (ImportError, AttributeError, OSError) as exc:
        raise AtomicCreateUnsupportedError("Linux linkat is unavailable") from exc

    linkat.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int
    )
    linkat.restype = ctypes.c_int
    source = f"/proc/self/fd/{descriptor}".encode("ascii")
    at_fdcwd = -100
    at_symlink_follow = 0x400
    if linkat(at_fdcwd, source, dir_fd, os.fsencode(name), at_symlink_follow) == 0:
        return

    error = ctypes.get_errno()
    if error in (errno.ENOENT, errno.EACCES, errno.ENOTDIR, errno.ELOOP):
        # Distinguish an inaccessible proc descriptor from a destination error.
        try:
            os.stat(source)
        except OSError as exc:
            raise AtomicCreateUnsupportedError(
                "Linux /proc/self/fd is unavailable for publication"
            ) from exc
    raise OSError(error, os.strerror(error), name)


def _windows_private_file_dacl_matches(handle: int, expected: int) -> bool:
    """Compare protected ACLs on the prepared handle before publishing."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.c_void_p
    local_free = kernel32.LocalFree
    local_free.argtypes = (pointer,)
    local_free.restype = pointer
    get_dacl = advapi.GetSecurityDescriptorDacl
    get_dacl.argtypes = (
        pointer, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(pointer), ctypes.POINTER(wintypes.BOOL),
    )
    get_dacl.restype = wintypes.BOOL
    get_control = advapi.GetSecurityDescriptorControl
    get_control.argtypes = (pointer, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD))
    get_control.restype = wintypes.BOOL
    get_security = advapi.GetSecurityInfo
    get_security.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, pointer,
        pointer, pointer, pointer, ctypes.POINTER(pointer),
    )
    get_security.restype = wintypes.DWORD

    def acl_bytes(descriptor: int | ctypes.c_void_p) -> tuple[bytes, ...] | None:
        control, revision = wintypes.WORD(), wintypes.DWORD()
        if not get_control(descriptor, ctypes.byref(control), ctypes.byref(revision)):
            return None
        if not control.value & 0x1000:  # SE_DACL_PROTECTED
            return None
        present, defaulted, acl = wintypes.BOOL(), wintypes.BOOL(), pointer()
        if not get_dacl(descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted)):
            return None
        if not present.value or defaulted.value or not acl.value:
            return None
        header = ctypes.string_at(acl, 8)
        length = int.from_bytes(header[2:4], "little")
        count = int.from_bytes(header[4:6], "little")
        if not 8 <= length <= 4096 or count != 2:
            return None
        raw = ctypes.string_at(acl, length)
        records = []
        offset = 8
        for _ in range(count):
            size = int.from_bytes(raw[offset + 2:offset + 4], "little")
            if size < 8 or offset + size > length:
                return None
            records.append(raw[offset:offset + size])
            offset += size
        return tuple(records)

    actual = pointer()
    # SE_FILE_OBJECT, DACL_SECURITY_INFORMATION. The OS owns the copied descriptor.
    if get_security(handle, 1, 4, None, None, None, None, ctypes.byref(actual)) != 0:
        return False
    try:
        required = acl_bytes(expected)
        return required is not None and required == acl_bytes(actual)
    finally:
        local_free(actual)


def windows_destination_is_protected(parent: WindowsDirectoryPin) -> bool:
    """Reject destination directories writable by principals other than the caller or administrators."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes

    a = ctypes.WinDLL("advapi32", use_last_error=True)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    ptr = ctypes.c_void_p
    a.GetSecurityInfo.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ptr), ptr,
        ctypes.POINTER(ptr), ptr, ctypes.POINTER(ptr),
    )
    a.GetSecurityInfo.restype = wintypes.DWORD
    a.GetSecurityDescriptorControl.argtypes = (ptr, ctypes.POINTER(wintypes.WORD), ctypes.POINTER(wintypes.DWORD))
    a.GetSecurityDescriptorControl.restype = wintypes.BOOL
    a.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    a.OpenProcessToken.restype = wintypes.BOOL
    a.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ptr, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    a.GetTokenInformation.restype = wintypes.BOOL
    a.GetLengthSid.argtypes = (ptr,)
    a.GetLengthSid.restype = wintypes.DWORD
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    k.CloseHandle.restype = wintypes.BOOL
    k.LocalFree.argtypes = (ptr,)
    k.LocalFree.restype = ptr
    token = wintypes.HANDLE()
    if not a.OpenProcessToken(k.GetCurrentProcess(), 8, ctypes.byref(token)):
        return False
    descriptor, owner, dacl = ptr(), ptr(), ptr()
    try:
        size = wintypes.DWORD()
        a.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if not 1 <= size.value <= 4096:
            return False
        user = ctypes.create_string_buffer(size.value)
        if not a.GetTokenInformation(token, 1, user, size.value, ctypes.byref(size)):
            return False
        user_sid = ptr.from_buffer(user).value
        if not user_sid:
            return False
        # S-1-5-18 (LocalSystem) and S-1-5-32-544 (built-in Administrators).
        trusted = {
            ctypes.string_at(user_sid, a.GetLengthSid(user_sid)),
            bytes.fromhex("010100000000000512000000"),
            bytes.fromhex("01020000000000052000000020020000"),
        }
        if a.GetSecurityInfo(parent.handle, 1, 5, ctypes.byref(owner), None, ctypes.byref(dacl),
                             None, ctypes.byref(descriptor)) != 0:
            return False
        if not owner.value or not dacl.value or ctypes.string_at(owner, a.GetLengthSid(owner)) not in trusted:
            return False
        # S-1-3-4 applies only to the already verified object owner.
        trusted.add(bytes.fromhex("010100000000000304000000"))
        if not a.GetSecurityDescriptorControl(descriptor, ctypes.byref(control := wintypes.WORD()),
                                              ctypes.byref(wintypes.DWORD())) or not control.value & 0x1000:
            return False  # Require inheritance off at the destination.
        header = ctypes.string_at(dacl, 8)
        n = int.from_bytes(header[2:4], "little")
        count = int.from_bytes(header[4:6], "little")
        if not 8 <= n <= 8192 or count > 128:
            return False
        raw = ctypes.string_at(dacl, n)
        offset = 8
        for _ in range(count):
            if offset + 8 > n:
                return False
            kind, flags = raw[offset], raw[offset + 1]
            length = int.from_bytes(raw[offset + 2:offset + 4], "little")
            if length < 16 or offset + length > n or kind not in {0, 1}:
                return False
            mask = int.from_bytes(raw[offset + 4:offset + 8], "little")
            sid = raw[offset + 8:offset + length]
            offset += length
            if not flags & 8 and kind == 0 and mask & 0x500D0156 and sid not in trusted:
                return False
        return True
    finally:
        if descriptor.value:
            k.LocalFree(descriptor)
        k.CloseHandle(token)


def atomic_create_windows_pinned(parent: WindowsDirectoryPin, name: str, data: bytes) -> os.stat_result | None:
    """Publish by the prepared file handle inside a held pin_windows_directory context."""
    if os.name != "nt":
        raise AtomicCreateUnsupportedError("handle rename requires Windows")
    import ctypes
    import msvcrt
    from ctypes import wintypes

    entry = _validate_single_entry_name(name)
    destination = entry.encode("utf-16-le")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_info = kernel32.SetFileInformationByHandle
    set_info.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    set_info.restype = wintypes.BOOL
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    close_handle.restype = wintypes.BOOL

    class _RenameInfo(ctypes.Structure):
        _fields_ = [
            ("flags", wintypes.DWORD), ("root", wintypes.HANDLE),
            ("length", wintypes.DWORD), ("name", ctypes.c_wchar * 1),
        ]

    # Ensure room for the aligned fixed header and the optional trailing NUL.
    name_offset = _RenameInfo.name.offset
    rename_buffer = ctypes.create_string_buffer(max(
        ctypes.sizeof(_RenameInfo), name_offset + len(destination) + 2,
    ))
    rename = _RenameInfo.from_buffer(rename_buffer)
    rename.root = parent.handle
    rename.length = len(destination)
    ctypes.memmove(ctypes.addressof(rename_buffer) + name_offset, destination, len(destination))

    class _RenameIoStatus(ctypes.Structure):
        _fields_ = [("status_or_pointer", ctypes.c_void_p), ("information", ctypes.c_size_t)]

    ntdll = ctypes.WinDLL("ntdll")
    nt_set_info = ntdll.NtSetInformationFile
    nt_set_info.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(_RenameIoStatus), ctypes.c_void_p,
        wintypes.ULONG, wintypes.ULONG,
    )
    nt_set_info.restype = wintypes.LONG
    to_dos_error = ntdll.RtlNtStatusToDosError
    to_dos_error.argtypes = (wintypes.LONG,)
    to_dos_error.restype = wintypes.ULONG



    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
    )
    convert.restype = wintypes.BOOL
    local_free = kernel32.LocalFree
    local_free.argtypes = (ctypes.c_void_p,)
    local_free.restype = ctypes.c_void_p
    sd = ctypes.c_void_p()
    # Protected DACL, full access only to the file owner and Local System.
    if not convert("D:P(A;;FA;;;OW)(A;;FA;;;SY)", 1, ctypes.byref(sd), None) or not sd.value:
        raise ctypes.WinError(ctypes.get_last_error())

    handle: int | None = None
    descriptor: int | None = None
    committed = False
    try:
        for _ in range(_CREATE_TEMP_ATTEMPTS):
            name = f".fxapk-{uuid4().hex}.tmp"
            try:
                handle = _windows_relative_handle(
                    parent.handle, name, access=0x40030080, share=0,
                    create=True, security_descriptor=sd.value,
                )
                break
            except OSError as failure:
                if not _destination_exists(failure):
                    raise
        if handle is None:
            raise FileExistsError("could not allocate private Windows staging file")
        if not _windows_private_file_dacl_matches(handle, sd.value):
            raise PermissionError("Windows staging file did not retain its restricted DACL")
        descriptor = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY | os.O_NOINHERIT)
        _write_all_fsynced(descriptor, data)
        identity = os.fstat(descriptor)
        io_status = _RenameIoStatus()
        status = nt_set_info(handle, ctypes.byref(io_status), rename_buffer, ctypes.sizeof(rename_buffer), 10)
        if status < 0:  # FileRenameInformation via the native directory-relative interface.
            failure = ctypes.WinError(to_dos_error(status))
            if _destination_exists(failure):
                return None
            raise failure
        committed = True
        return identity
    finally:
        local_free(sd)
        if handle is not None:
            if not committed:
                disposition = ctypes.c_ubyte(1)
                if not set_info(handle, 4, ctypes.byref(disposition), ctypes.sizeof(disposition)):
                    logger.debug("Could not dispose private Windows staging handle")
            if descriptor is not None:
                os.close(descriptor)
            else:
                close_handle(handle)


def atomic_create_bytes_at(dir_fd: int, name: str, data: bytes) -> bool:
    """Atomically publish complete bytes to ``name`` inside pinned ``dir_fd`` if absent.

    Linux ``O_TMPFILE`` creates an unnamed inode in the caller's pinned
    directory. After writing and syncing it, ``linkat`` follows its open
    descriptor through ``/proc/self/fd`` and publishes it exclusively into
    that directory. Closing the temporary descriptor releases the inode
    if publication failed.

    Returns:
        ``True`` when this call published the file, ``False`` when ``name``
        already existed inside ``dir_fd`` or another creator won the race.

    Raises:
        ValueError: ``dir_fd`` is invalid or ``name`` is not a single entry name.
        AtomicCreateUnsupportedError: no safe pinned-handle publication primitive exists.
        OSError: descriptor verification, write/fsync, or publication failed.
    """
    if isinstance(dir_fd, bool) or not isinstance(dir_fd, int) or dir_fd < 0:
        raise ValueError("dir_fd must be a non-negative integer file descriptor")
    entry_name = _validate_single_entry_name(name)

    import sys

    o_tmpfile = getattr(os, "O_TMPFILE", 0)
    if sys.platform != "linux" or not o_tmpfile or os.open not in os.supports_dir_fd:
        raise AtomicCreateUnsupportedError(
            "platform cannot create a Linux O_TMPFILE relative to a directory handle"
        )

    dir_stat = os.fstat(dir_fd)
    if not stat.S_ISDIR(dir_stat.st_mode):
        raise NotADirectoryError(
            errno.ENOTDIR,
            "pinned descriptor is not a directory",
            entry_name,
        )

    flags = o_tmpfile | os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(".", flags, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        # Older kernels can report EISDIR or ENOENT for O_TMPFILE.
        if exc.errno in (errno.EOPNOTSUPP, errno.EISDIR, errno.ENOENT, errno.EINVAL, errno.ENOSYS):
            raise AtomicCreateUnsupportedError(
                f"O_TMPFILE is unavailable in the pinned directory: {entry_name}"
            ) from exc
        raise

    try:
        _write_all_fsynced(descriptor, data)
        try:
            _link_private_temporary_at(descriptor, dir_fd, entry_name)
        except AtomicCreateUnsupportedError:
            raise
        except OSError as exc:
            if _destination_exists(exc):
                return False
            if _link_unavailable(exc):
                raise AtomicCreateUnsupportedError(
                    f"filesystem cannot atomically create without replacing: {entry_name}"
                ) from exc
            raise
        return True
    finally:
        os.close(descriptor)


def _replace_temp(tmp: Path, target: Path) -> None:
    """Replace ``target`` and tolerate Windows' transient sharing race.

    Two independent writers can finish their unique temporary files at the
    same instant. POSIX serializes the two renames, while Windows may briefly
    return ``ERROR_ACCESS_DENIED`` for the loser even though neither file is
    held open. Retrying only that Windows ``PermissionError`` preserves the
    atomic last-writer-wins contract without masking persistent permission
    failures.
    """

    for attempt in range(_WINDOWS_REPLACE_RETRIES):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            if os.name != "nt" or attempt == _WINDOWS_REPLACE_RETRIES - 1:
                raise
            time.sleep(0.01 * (attempt + 1))


def _write_text_to_stream(stream: TextIO, data: str) -> None:
    """Write text to an already-open atomic temporary stream."""

    stream.write(data)


def _write_bytes_to_stream(stream: BinaryIO, data: bytes) -> None:
    """Write bytes to an already-open atomic temporary stream."""

    stream.write(data)


def _published_temp_identity(
    temporary: Path, target: Path, expected: os.stat_result | None,
) -> bool:
    """Recognize this replacement after an interrupt, not a pre-existing output."""
    if expected is None or not expected.st_ino:
        return False
    try:
        temporary.lstat()
    except FileNotFoundError:
        try:
            current = target.lstat()
        except OSError:
            return False
        return (
            stat.S_ISREG(current.st_mode)
            and os.path.samestat(expected, current)
            and (expected.st_size, expected.st_mtime_ns) == (current.st_size, current.st_mtime_ns)
        )
    except OSError:
        return False
    return False


def atomic_write_text(
    path: str | os.PathLike[str],
    data: str,
    *,
    newline: str | None = "",
    on_replaced: Callable[[Path], None] | None = None,
) -> None:
    """把 ``data`` 原子写入 ``path``（UTF-8）：同目录 tmp → ``os.replace`` 覆盖。

    临时文件通过 ``O_CREAT|O_EXCL`` 以 ``0o600`` 创建，而不是先公开创建再 chmod。
    POSIX 的 rename/replace 替换的是目录项：成功后目标名称指向原临时文件 inode，该 inode
    的 mode 不变，因此最终目标也保持受限权限。Windows 的 mode 不等价于 ACL，无法据此
    声称实现账户隔离；Windows 仅保留独占创建和原子替换保证。

    多进程并发写同一文件时各写各的 ``.tmp``，再各自 ``os.replace``（同目录、原子，
    最后一个胜出但永远是完整文件）。写 tmp 失败时清理残留的半截临时文件后重新抛出——
    目标文件此刻尚未被触碰，保持旧内容完整。

    Args:
        path: 目标文件路径。缺失的父目录会以受限创建 mode 逐级创建。
        data: 要写入的文本。
        on_replaced: Optional callback after successful replacement.

    Raises:
        OSError: 写临时文件、同步数据或 ``os.replace`` 失败时抛出。
    """

    # The default gives canonical LF bytes. Callers replacing existing
    # text-mode output may opt into the previous platform newline convention.
    target = Path(path)
    temporary: Path | None = None
    descriptor: int | None = None
    try:
        _ensure_private_directory(target.parent)
        temporary, descriptor = _allocate_private_temporary(target)

        stream = os.fdopen(
            descriptor,
            "w",
            encoding="utf-8",
            newline=newline,
        )
        descriptor = None
        with stream:
            # newline="" 禁用文本模式换行翻译，否则 Windows 会把 "\n"
            # 写成 "\r\n"。原样编码可保证证据字节与跨平台 sha 一致。
            _write_text_to_stream(stream, data)
            stream.flush()
            os.fsync(stream.fileno())

        expected = None
        if on_replaced is not None:
            try:
                expected = temporary.lstat()
            except OSError:
                expected = None
        replaced = False
        try:
            _replace_temp(temporary, target)
            replaced = True
        finally:
            if on_replaced is not None and (replaced or _published_temp_identity(temporary, target, expected)):
                on_replaced(target)
        temporary = None
    except BaseException:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                logger.debug(
                    "[atomic] 关闭临时文件失败：%s",
                    temporary,
                    exc_info=True,
                )
            descriptor = None
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                logger.debug(
                    "[atomic] 清理临时文件失败：%s",
                    temporary,
                    exc_info=True,
                )
        raise


def atomic_write_bytes(path: str | os.PathLike[str], data: bytes) -> None:
    """把 ``data`` 原子写入 ``path``（二进制）：同目录 tmp → ``os.replace`` 覆盖。

    临时文件通过 ``O_CREAT|O_EXCL`` 以 ``0o600`` 创建，而不是事后 chmod。POSIX
    ``os.replace`` 让目标名称指向临时文件原有 inode，因而会保留该 inode 的 ``0o600``
    权限。Windows 不会把这一 mode 转换成等价的 owner-only ACL，因此不声称 Windows
    账户隔离，只保证独占临时名和原子替换。

    与 :func:`atomic_write_text` 保持同一“要么旧内容完整、要么新内容完整、绝不留半截”
    不变式，用于落盘取证制品的原始字节。

    Args:
        path: 目标文件路径。缺失的父目录会以受限创建 mode 逐级创建。
        data: 要写入的原始字节。

    Raises:
        OSError: 写临时文件、同步数据或 ``os.replace`` 失败时抛出。
    """

    target = Path(path)
    temporary: Path | None = None
    descriptor: int | None = None
    try:
        _ensure_private_directory(target.parent)
        temporary, descriptor = _allocate_private_temporary(target)

        stream = os.fdopen(descriptor, "wb")
        descriptor = None
        with stream:
            _write_bytes_to_stream(stream, data)
            stream.flush()
            os.fsync(stream.fileno())

        _replace_temp(temporary, target)
        temporary = None
    except BaseException:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                logger.debug(
                    "[atomic] 关闭临时文件失败：%s",
                    temporary,
                    exc_info=True,
                )
            descriptor = None
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                logger.debug(
                    "[atomic] 清理临时文件失败：%s",
                    temporary,
                    exc_info=True,
                )
        raise
