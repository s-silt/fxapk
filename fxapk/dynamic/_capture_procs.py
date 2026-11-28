"""fxapk.dynamic._capture_procs — capture 本地路径辅助（纯搬移，经 ``fxapk.dynamic.capture`` 再导出）。"""

from __future__ import annotations

from pathlib import Path


def _path_is_ascii(p: Path) -> bool:
    """本地路径是否纯 ASCII。Windows 下 adb.exe 对含中文/非 ASCII 的本地目标路径 pull 会失败（argv 编码）。"""
    try:
        str(p).encode("ascii")
    except UnicodeEncodeError:
        return False
    return True
