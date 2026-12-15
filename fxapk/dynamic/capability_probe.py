"""抓包能力**探测** —— 探本次抓包实际可用的能力（主机侧工具 + 设备侧 tcpdump/root）。

与 [capabilities.py] 分工：本模块碰 adb / 文件系统 IO（best-effort、绝不抛），产出**能力集**；
capabilities.resolve 是纯逻辑，消费这个能力集做模式门控 / 降级判断。doctor 分层体检、capture 起手
门控共用本探测入口，保证"体检说环境行"与"抓包真能跑"用同一份能力事实。
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import stat
import struct
from collections.abc import Callable
from pathlib import Path

from fxapk.dynamic import capabilities as _caps

logger = logging.getLogger(__name__)

#: 设备无 tcpdump 时可 push 的二进制路径（与 capture._TCPDUMP_ENV 同名，须与设备 ABI 匹配）。
_TCPDUMP_ENV = "FXAPK_TCPDUMP_BIN"
#: 设备无 eCapture 时可 push 的 ARM64 二进制路径（与 capture._ECAPTURE_ENV 同名）。
_ECAPTURE_ENV = "FXAPK_ECAPTURE_BIN"
#: 设备已有 /data/local/tmp/ecapture 且未设 FXAPK_ECAPTURE_BIN 时，须匹配的 64 位 SHA-256。
_ECAPTURE_SHA256_ENV = "FXAPK_ECAPTURE_SHA256"
_ECAPTURE_REMOTE = "/data/local/tmp/ecapture"
_ECAPTURE_ARM64_ABIS = frozenset({"arm64-v8a", "arm64", "aarch64"})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_REMOTE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
ECAPTURE_REMOTE_CHECK_CMD = f'[ "$(id -u)" = 0 ] && test -x {_ECAPTURE_REMOTE}'


def is_arm64_abi(abi: str | None) -> bool:
    """判断设备 ABI 是否支持 ARM64 eCapture。"""
    norm = (abi or "").strip().lower()
    return norm in _ECAPTURE_ARM64_ABIS or "arm64" in norm


def parse_ecapture_sha256(raw: str | None) -> str | None:
    """严格校验 64 位十六进制 SHA-256，返回小写摘要；非法返回 None。"""
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    return val.lower() if _SHA256_HEX_RE.fullmatch(val) else None


def configured_ecapture_sha256() -> tuple[str | None, bool]:
    """读取 ``FXAPK_ECAPTURE_SHA256`` → ``(小写摘要或 None, 是否配置了非法值)``。"""
    raw = (os.environ.get(_ECAPTURE_SHA256_ENV) or "").strip()
    if not raw:
        return None, False
    parsed = parse_ecapture_sha256(raw)
    return (parsed, False) if parsed is not None else (None, True)


def ecapture_remote_sha256_cmd(expected_sha256: str, remote_path: str = _ECAPTURE_REMOTE) -> str:
    """构造以 root 校验远端文件非符号链接、可执行且 SHA-256 精确匹配的 shell 命令。"""
    digest = parse_ecapture_sha256(expected_sha256)
    if digest is None:
        raise ValueError("invalid ecapture sha256")
    if (
        not isinstance(remote_path, str)
        or not _SAFE_REMOTE_PATH_RE.fullmatch(remote_path)
        or ".." in remote_path
    ):
        raise ValueError("invalid remote ecapture path")
    return (
        f'[ "$(id -u)" = 0 ] && test -f {remote_path} '
        f'&& ! test -L {remote_path} && test -x {remote_path} '
        f'&& out=$(sha256sum {remote_path} 2>/dev/null) '
        f'&& set -- $out && [ "$(printf %s "$1" | tr A-F a-f)" = {digest} ]'
    )


def _open_regular_arm64_elf(path: Path) -> bytes | None:
    """内部辅助：校验并读取 20 字节 ELF64 LE ET_EXEC/ET_DYN AArch64 头（拒绝符号链接）。"""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        return None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    fh = None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        fh = os.fdopen(fd, "rb")
    except OSError:
        os.close(fd)
        return None
    with fh:
        head = fh.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
        return None
    e_type, e_machine = struct.unpack_from("<HH", head, 16)
    return head if (e_type in (2, 3) and e_machine == 183) else None


def is_valid_arm64_ecapture_bin(path: Path) -> bool:
    """严格校验主机待推 eCapture 二进制：非符号链接常规文件 + ELF64 LE ET_EXEC/ET_DYN AArch64。"""
    try:
        return _open_regular_arm64_elf(path) is not None
    except OSError:
        logger.debug("[capability_probe] 校验 eCapture 二进制失败", exc_info=True)
        return False


def hash_arm64_ecapture_bin(path: Path) -> str | None:
    """单次无 TOCTOU 打开：校验主机 ARM64 ELF 二进制并计算小写 SHA-256；非法/失败返回 None。"""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return None
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        fh = None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return None
            fh = os.fdopen(fd, "rb")
        except OSError:
            os.close(fd)
            return None
        hasher = hashlib.sha256()
        with fh:
            first = fh.read(65536)
            if len(first) < 20 or first[:4] != b"\x7fELF" or first[4] != 2 or first[5] != 1:
                return None
            e_type, e_machine = struct.unpack_from("<HH", first, 16)
            if e_type not in (2, 3) or e_machine != 183:
                return None
            hasher.update(first)
            while chunk := fh.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        logger.debug("[capability_probe] 计算 eCapture 二进制 SHA-256 失败", exc_info=True)
        return None


def ecapture_identity_status(
    serial: str | None,
    *,
    remote_check: Callable[[str, str | None], bool] | None = None,
) -> tuple[str, str]:
    """核验 eCapture 可信二进制身份（假设调用方已确认设备为 ARM64 Root）。

    优先级 1：主机配置了 ``FXAPK_ECAPTURE_BIN``（优先于设备上任何既有未校验文件）；
    优先级 2：未配置主机二进制时，远端 ``/data/local/tmp/ecapture`` 必须匹配 ``FXAPK_ECAPTURE_SHA256``。
    """
    from fxapk.dynamic import provision

    pinned_sha, sha_invalid = configured_ecapture_sha256()
    if sha_invalid:
        return "invalid_ecapture_sha256", ""
    host_bin = (os.environ.get(_ECAPTURE_ENV) or "").strip()
    if host_bin:
        host_sha = hash_arm64_ecapture_bin(Path(host_bin))
        if host_sha is None:
            return "invalid_host_binary", host_bin
        if pinned_sha is not None and host_sha != pinned_sha:
            return "host_binary_sha256_mismatch", host_sha
        return "host_ready", host_sha
    checker = remote_check if remote_check is not None else provision._adb_root_shell
    if pinned_sha is not None:
        if checker(ecapture_remote_sha256_cmd(pinned_sha), serial):
            return "remote_verified", pinned_sha
        if checker(ECAPTURE_REMOTE_CHECK_CMD, serial):
            return "unverified_binary", ""
        return "not_deployed", ""
    if checker(ECAPTURE_REMOTE_CHECK_CMD, serial):
        return "unverified_binary", ""
    return "not_deployed", ""


def probe_available(serial: str | None = None) -> set[str]:
    """探测本次抓包实际可用的能力集（主机侧工具 + 设备侧 tcpdump/root）。碰 adb IO、best-effort、绝不抛。

    主机侧：adb / frida / mitmproxy / tshark。设备侧（仅有在线设备时探）：root 抓包权限、tcpdump 可用。
    ★ca_trusted（mitm CA 是否已装进设备信任库）暂不探——保守视为不满足，使 mitm 明文层保守判不可达，
    不误报代理明文可用（精确探测留后续 slice）。
    """
    from fxapk.core import device, tools

    caps: set[str] = set()
    try:
        if tools.has_adb():
            caps.add(_caps.CAP_ADB)
        if device.has_frida():
            caps.add(_caps.CAP_FRIDA)
        if device.has_mitmproxy():
            caps.add(_caps.CAP_MITMPROXY)
        if _has_tshark():
            caps.add(_caps.CAP_TSHARK)
        if device.has_device():
            caps.add(_caps.CAP_DEVICE)
            caps |= _probe_device_side(serial)
    except Exception:
        logger.exception("[capability_probe] 能力探测异常（返回已探到的部分）")
    return caps


def _has_tshark() -> bool:
    """主机侧 tshark 是否可用（keylog 深度解密需要）。探测失败按不可用。"""
    try:
        from fxapk.dynamic.tshark_backend import has_tshark

        return has_tshark()
    except Exception:
        logger.debug("[capability_probe] tshark 探测失败，按不可用", exc_info=True)
        return False


def _probe_device_side(serial: str | None) -> set[str]:
    """探设备侧能力（root 抓包权限 / tcpdump 可用）。需 adb 到设备，best-effort、绝不抛。

    复用 provision._adb_root_shell（adbd-root 直执 / 多形态 su 兜底，同 floor pcap 起动逻辑）。
    """
    from fxapk.dynamic import provision

    caps: set[str] = set()
    try:
        is_root = provision._adb_root_shell('[ "$(id -u)" = 0 ]', serial)
        if is_root:
            caps.add(_caps.CAP_ROOT_CAPTURE)
        # 设备 tcpdump：已装（command -v）→ 直接可用；否则配了 FXAPK_TCPDUMP_BIN 且文件在 → 可 push。
        if provision._adb_root_shell("command -v tcpdump >/dev/null 2>&1", serial):
            caps.add(_caps.CAP_DEVICE_TCPDUMP)
        else:
            src = os.environ.get(_TCPDUMP_ENV)
            if src and Path(src).is_file():
                caps.add(_caps.CAP_DEVICE_TCPDUMP)  # 可 push 上去
        if is_root and is_arm64_abi(provision.device_abi(serial)):
            id_status, _ = ecapture_identity_status(serial)
            if id_status in ("host_ready", "remote_verified"):
                caps.add(_caps.CAP_ECAPTURE)
    except Exception:
        logger.exception("[capability_probe] 设备侧能力探测异常")
    return caps
