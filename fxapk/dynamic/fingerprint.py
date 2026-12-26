"""旧路径兼容：``favicon_hash`` / ``mmh3_x86_32`` 已下沉到 :mod:`fxapk.network.fingerprints`。

本模块只为仓外调用方保留 re-export；仓内代码一律从 ``fxapk.network.fingerprints`` 导入
（``tests/test_phase_b_boundaries.py`` 锁定）。
"""

from __future__ import annotations

from fxapk.network.fingerprints import favicon_hash, mmh3_x86_32

__all__ = ["mmh3_x86_32", "favicon_hash"]
