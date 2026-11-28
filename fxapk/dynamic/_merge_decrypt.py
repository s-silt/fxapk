"""fxapk.dynamic._merge_decrypt — merge 信封解析辅助（纯搬移，经 ``fxapk.dynamic.merge`` 再导出）。"""

from __future__ import annotations

import json
from typing import Any


def _parse_envelope(body: Any) -> dict[str, Any] | None:
    """把报文体（str 或 dict）解析为信封 dict，须含 data 与 timestamp 两键；否则 None。"""
    obj: Any = body
    if isinstance(body, str):
        if not body.strip():
            return None
        try:
            obj = json.loads(body)
        except (ValueError, RecursionError):
            # ★RecursionError 与坏 JSON 同等对待：body 是任意抓到的响应体，
            #   数千层嵌套 JSON 会让 json.loads 溢出——逃逸会冒到
            #   decrypt_runtime_messages 外层 except，丢掉全部已解密端点与统计。
            return None
    if not isinstance(obj, dict):
        return None
    if "data" not in obj or "timestamp" not in obj:
        return None
    data = obj.get("data")
    if not isinstance(data, str) or not data:
        return None
    return {"data": data, "timestamp": obj.get("timestamp")}
