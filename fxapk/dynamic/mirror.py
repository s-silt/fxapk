"""Optional read-only Android screen preview for a single dynamic session."""

from __future__ import annotations

import logging
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager

from fxapk.core import device, tools
from fxapk.core.proctree import OwnedProcessSession

logger = logging.getLogger(__name__)


def _target(serial: str | None) -> str | None:
    online = device._online_serials_quiet()
    if serial is None:
        serial = os.environ.get("ANDROID_SERIAL") or (online[0] if len(online) == 1 else None)
    if not serial or online.count(serial) != 1 or any(c.isspace() for c in serial):
        return None
    return serial


def _start(
    serial: str | None, *, wait_for_frame: bool,
) -> tuple[str | None, OwnedProcessSession | None]:
    adb = tools.adb_path()
    if not adb:
        return serial, None
    client = tools.executable_path("scrcpy")
    if not client:
        logger.warning("未找到 scrcpy，跳过实时投屏。可配置 fxapk-tools.json 或使用 --no-mirror。")
        return serial, None
    if os.name == "nt" and not client.lower().endswith(".exe"):
        logger.warning("请配置 scrcpy.exe，跳过实时投屏。")
        return serial, None
    target = _target(serial)
    if target is None:
        logger.warning("无法确认唯一的在线目标设备，跳过实时投屏。")
        return serial, None
    command = [
        client, f"--serial={target}", "--no-control", "--no-audio", "--no-power-on",
        "--max-size=1280", "--max-fps=30", "--window-title=fxapk 实时观察",
        "--print-fps" if wait_for_frame else "--verbosity=error",
    ]
    session = OwnedProcessSession.start(
        command, env=dict(os.environ, ADB=adb, ANDROID_SERIAL=target), max_processes=None,
    )
    return target, session


def _wait_for_frame(session: OwnedProcessSession) -> None:
    deadline = time.monotonic() + 2.5
    while (remaining := deadline - time.monotonic()) > 0:
        kind, line = session.recv_line(remaining)
        if kind != "line" or not line:
            return
        if re.search(rb"\b(?:Texture: [1-9]\d*x[1-9]\d*|[1-9]\d* fps)\b", line):
            return


@contextmanager
def mirror_session(
    serial: str | None, *, enabled: bool, wait_for_frame: bool = False,
) -> Iterator[str | None]:
    session = None
    try:
        if enabled:
            try:
                serial, session = _start(serial, wait_for_frame=wait_for_frame)
                if session is not None and wait_for_frame:
                    _wait_for_frame(session)
            except Exception as exc:
                logger.warning("实时投屏启动失败（%s），继续执行。", type(exc).__name__)
        yield serial
    finally:
        if session is not None:
            try:
                code = session.poll()
                if code == 2:
                    logger.info("投屏设备已断开。")
                elif code:
                    logger.warning("scrcpy 退出码 %s，请检查设备连接和投屏环境。", code)
            except Exception as exc:
                logger.warning("实时投屏状态检查失败（%s）。", type(exc).__name__)
            try:
                if not session.kill_and_reap():
                    logger.warning("无法确认实时投屏进程已全部退出。")
            except Exception as exc:
                logger.warning("实时投屏清理失败（%s）。", type(exc).__name__)
