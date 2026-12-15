"""抓包能力**探测** —— 探本次抓包实际可用的能力（主机侧工具 + 设备侧 tcpdump/root）。

与 [capabilities.py] 分工：本模块碰 adb / 文件系统 IO（best-effort、绝不抛），产出**能力集**；
capabilities.resolve 是纯逻辑，消费这个能力集做模式门控 / 降级判断。doctor 分层体检、capture 起手
门控共用本探测入口，保证"体检说环境行"与"抓包真能跑"用同一份能力事实。
"""

from __future__ import annotations

import logging
import os
import stat
import struct
from pathlib import Path

from fxapk.dynamic import capabilities as _caps

logger = logging.getLogger(__name__)

#: 设备无 tcpdump 时可 push 的二进制路径（与 capture._TCPDUMP_ENV 同名，须与设备 ABI 匹配）。
_TCPDUMP_ENV = "FXAPK_TCPDUMP_BIN"
#: 设备无 eCapture 时可 push 的 ARM64 二进制路径（与 capture._ECAPTURE_ENV 同名）。
_ECAPTURE_ENV = "FXAPK_ECAPTURE_BIN"
_ECAPTURE_REMOTE = "/data/local/tmp/ecapture"
ECAPTURE_REMOTE_CHECK_CMD = f'[ "$(id -u)" = 0 ] && test -x {_ECAPTURE_REMOTE}'


def is_valid_arm64_ecapture_bin(path: Path) -> bool:
    """严格校验主机待推 eCapture 二进制：非符号链接常规文件 + ELF64 LE ET_EXEC/ET_DYN AArch64。"""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return False
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        fh = None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return False
            fh = os.fdopen(fd, "rb")
        except OSError:
            os.close(fd)
            return False
        with fh:
            head = fh.read(20)
        if len(head) < 20 or head[:4] != b"\x7fELF":
            return False
        if head[4] != 2 or head[5] != 1:  # ELFCLASS64 + ELFDATA2LSB
            return False
        e_type, e_machine = struct.unpack_from("<HH", head, 16)
        return e_type in (2, 3) and e_machine == 183  # ET_EXEC/ET_DYN + EM_AARCH64
    except OSError:
        logger.debug("[capability_probe] 校验 eCapture 二进制失败", exc_info=True)
        return False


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
        if is_root:
            if provision._adb_root_shell(ECAPTURE_REMOTE_CHECK_CMD, serial):
                caps.add(_caps.CAP_ECAPTURE)
            else:
                esrc = (os.environ.get(_ECAPTURE_ENV) or "").strip()
                if esrc and is_valid_arm64_ecapture_bin(Path(esrc)):
                    caps.add(_caps.CAP_ECAPTURE)
    except Exception:
        logger.exception("[capability_probe] 设备侧能力探测异常")
    return caps
