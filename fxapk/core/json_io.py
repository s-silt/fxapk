"""Bounded strict JSON input shared by collection and review layers.

Only bytes, finite JSON and depth are checked here. Package identity, provenance,
and evidence acceptance belong to their domain-specific validators.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, BinaryIO
from fxapk.core.bounded_io import read_limited
from fxapk.core.json_contract import parse_finite_json_float, reject_nonfinite_json_constant


def _parse_strict_json_bytes_bounded(raw: bytes, limit: int, depth_limit: int) -> Any:
    if len(raw) > limit:
        raise OverflowError(f"file size exceeds {limit} while reading")
    try:
        payload = json.loads(
            raw.decode("utf-8"),
            parse_constant=reject_nonfinite_json_constant,
            parse_float=parse_finite_json_float,
        )
        depth = json_depth(payload)
    except RecursionError as exc:
        raise OverflowError(f"JSON depth exceeds {depth_limit}") from exc
    if depth > depth_limit:
        raise OverflowError(f"JSON depth exceeds {depth_limit}")
    return payload


def read_json_stream_bounded(
    stream: BinaryIO, limit: int, depth_limit: int
) -> tuple[Any, bytes]:
    """从已打开二进制句柄读取有大小和深度上限的严格 JSON（不关闭句柄）。"""
    if isinstance(depth_limit, bool) or not isinstance(depth_limit, int) or depth_limit < 0:
        raise ValueError("invalid_depth_limit")
    raw = read_limited(stream, limit)
    return _parse_strict_json_bytes_bounded(raw, limit, depth_limit), raw


def read_json_bounded(path: Path, limit: int, depth_limit: int) -> tuple[Any, bytes]:
    """读取有大小和深度上限的 JSON。NaN / Infinity 走公开 JSON 契约，直接拒绝。"""
    if path.is_symlink():
        raise ValueError("unsafe symlink")
    size = path.stat().st_size
    if size > limit:
        raise OverflowError(f"file size {size} exceeds {limit}")
    # The file can grow after stat(). Bound the actual read as well, rather
    # than trusting an earlier size observation to limit allocation.
    with path.open("rb") as stream:
        raw = read_limited(stream, limit)
    return _parse_strict_json_bytes_bounded(raw, limit, depth_limit), raw


#: 与既有 report ingestion 一致的默认上限（case.py / phase2 inventory）。
REPORT_JSON_MAX_BYTES = 128 * 1024 * 1024
SMALL_JSON_MAX_BYTES = 16 * 1024 * 1024  # manifest / labels / meta / 参数文件
JSON_MAX_DEPTH = 64


class BoundedJsonError(ValueError):
    """输入超过字节或深度上限。继承 ValueError：既有 ``except ValueError`` / JSONDecodeError 处理路径照常接住。"""


def read_bytes_bounded(path: Path, limit: int) -> bytes:
    """``Path.read_bytes`` 的有界版：超过 limit 抛 BoundedJsonError，不预分配。"""
    with path.open("rb") as stream:
        raw = read_limited(stream, limit)
    if len(raw) > limit:
        raise BoundedJsonError(f"file exceeds {limit} bytes")
    return raw


def read_text_bounded(path: Path, limit: int) -> str:
    """``Path.read_text(encoding="utf-8")`` 的有界版，保持其通用换行归一（\\r\\n、\\r → \\n）。"""
    text = read_bytes_bounded(path, limit).decode("utf-8")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def loads_bounded(text: str | bytes, depth_limit: int = JSON_MAX_DEPTH, **kwargs: Any) -> Any:
    """``json.loads`` + 深度上限；深嵌套触发的 RecursionError 映射为 BoundedJsonError。

    bytes 交给 json.loads 自动识别编码。
    """
    try:
        value = json.loads(text, **kwargs)
        depth = json_depth(value)
    except RecursionError as exc:
        raise BoundedJsonError("JSON nesting too deep") from exc
    if depth > depth_limit:
        raise BoundedJsonError(f"JSON depth exceeds {depth_limit}")
    return value


def load_json_file(
    path: Path, *, limit: int, depth_limit: int = JSON_MAX_DEPTH, **kwargs: Any
) -> Any:
    return loads_bounded(read_text_bounded(path, limit), depth_limit, **kwargs)


def json_depth(value: Any, current: int = 0) -> int:
    if isinstance(value, dict):
        if not value:
            return current + 1
        return max(json_depth(k, current + 1) for k in value) if not value.values() else max(
            max(json_depth(k, current + 1) for k in value),
            max(json_depth(v, current + 1) for v in value.values()),
        )
    if isinstance(value, list):
        return current + 1 if not value else max(
            json_depth(item, current + 1) for item in value
        )
    return current
