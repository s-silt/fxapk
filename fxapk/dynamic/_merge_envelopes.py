"""运行时信封解密：消息 / 加密事件读取、候选配方解密、配方摘要入 meta 前的合并与明文端点提取（自 ``fxapk.dynamic.merge`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
from typing import Any
from fxapk.dynamic.capture_provenance import (
    scoped_evidence,
)
from fxapk.dynamic.runtime_input import RuntimeReadFailure
from fxapk.core.models import (
    Endpoint,
)
from fxapk.dynamic._merge_decrypt import _parse_envelope as _parse_envelope
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.dynamic.merge as _facade_module

logger = logging.getLogger("fxapk.dynamic.merge")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.merge")


def _load_runtime_messages(runtime_report_path: str) -> list[dict[str, Any]]:
    """读 runtime_report.json 的 messages 数组；缺文件/坏 JSON/无字段 → []（不抛）。

    经 :func:`_read_runtime_payload` 拿解析结果——在 merge_and_rerender 的缓存作用域内，
    同一路径只读+解析一次（解析失败已由 reader 记 exception，此处不重复记）。
    """
    payload = _facade()._read_runtime_payload(runtime_report_path)
    if isinstance(payload, RuntimeReadFailure):
        return []
    raw = payload.get("messages") if isinstance(payload, dict) else None
    if not isinstance(raw, list):
        return []
    return [_facade().bind_event(payload, "messages", i, m) for i, m in enumerate(raw) if isinstance(m, dict)]


def _decrypt_with_candidates(
    appcrypto: Any, data: str, candidates: list[Any], timestamp: Any
) -> str | None:
    """逐个候选配方尝试解密信封，返回首个解出的明文；全失败 → None（不抛）。

    候选按优先级排列（实测合并配方在前、纯静态兜底在后）：实测优先但绝不回归静态——
    实测配方解不出时自动落到静态配方，避免「实测覆盖把本可成功的静态解密拉成全失败」。
    """
    for recipe in candidates:
        plain = appcrypto.decrypt_envelope(data, recipe, timestamp)
        if plain is not None:
            return plain
    return None


def _load_events_field(runtime_report_path: str, field: str) -> list[dict[str, Any]]:
    """读 runtime_report.json 里某个事件数组字段（crypto_events/jsbridge_events/…）。

    缺文件/坏 JSON/无字段/旧版报告无该字段 → []（向后兼容，不抛）。经
    :func:`_read_runtime_payload` 共享单次解析——merge 作用域内同路径只读一次（解析失败
    已由 reader 记 exception，此处不重复记）。
    """
    payload = _facade()._read_runtime_payload(runtime_report_path)
    if isinstance(payload, RuntimeReadFailure):
        return []
    raw = payload.get(field) if isinstance(payload, dict) else None
    if not isinstance(raw, list):
        return []
    return [_facade().bind_event(payload, field, i, e) for i, e in enumerate(raw) if isinstance(e, dict)]


def _load_crypto_events(runtime_report_path: str) -> list[dict[str, Any]]:
    """读 runtime_report.json 的 crypto_events 数组（P0 运行时密钥 hook 产出）。"""
    return _facade()._load_events_field(runtime_report_path, "crypto_events")


def _merge_recipe_meta(
    static_meta: Any, live_meta: dict[str, Any] | None
) -> dict[str, Any] | None:
    """把运行时实测配方浅合并到静态配方上（实测非空字段覆盖静态）；都没有 → None。

    语义：实测拿到的字段（权威 key、恒定 iv）覆盖静态推断；实测没把握的字段（如变化的
    iv 未设 iv_derive）保留静态值——避免无依据地改写静态推断、或把单次 iv 误当 fixed。
    """
    base: dict[str, Any] = dict(static_meta) if isinstance(static_meta, dict) else {}
    if isinstance(live_meta, dict):
        for key, val in live_meta.items():
            if val not in (None, ""):
                base[key] = val
    return base or None


def _endpoints_from_plaintext(plaintext: str, source_url: str) -> list[Endpoint]:
    """从解密后的明文（合法 JSON 优先）抽端点：http(s) URL / /api 风格路径 / webName 关联域名。

    产 Endpoint(source="runtime-decrypted")。明文非 JSON 时退化为在文本上跑正则。
    """
    location = source_url or "runtime-decrypted"
    found: dict[str, Endpoint] = {}

    def _add(value: str, kind: str, snippet: str) -> None:
        value = value.strip()
        if not value or value in found:
            return
        found[value] = Endpoint(
            value=value,
            kind=kind,
            evidences=[
                scoped_evidence(source=_facade()._RUNTIME_DECRYPTED_SOURCE, location=location, snippet=snippet[:200])
            ],
            is_cleartext=value.lower().startswith("http://"),
        )

    # 优先把明文当 JSON 递归收集字符串值（精确，能抓到 webName 等）。
    # ★RecursionError 与 ValueError 同等对待：服务端可下发数千层嵌套 JSON，
    #   json.loads / 递归遍历都会撞递归上限——逃逸会让整个解密合并阶段被跳过
    #   （已解出的端点不再合并、runtime_decrypt_stats 不写入）。
    text_values: list[str] = []
    web_name = ""
    try:
        obj = _facade().json.loads(plaintext)
    except (ValueError, RecursionError):
        text_values = [plaintext]
    else:
        pairs, walk_truncated = _facade()._walk_json_strings(obj)
        for key, val in pairs:
            text_values.append(val)
            if key.lower() == "webname" and val:
                web_name = val
        if walk_truncated:
            # ★深度截断的分支可能藏端点：原文并入扫描文本走正则兜底，
            #   与 json.loads 失败的降级路径行为一致（257~990 层静默丢端点的修复）。
            text_values.append(plaintext)

    haystack = "\n".join(text_values) if text_values else plaintext

    for m in _facade()._PLAINTEXT_URL_RE.finditer(haystack):
        raw = m.group(0).rstrip(".,;)\"'")
        _add(raw, "url", raw)
        host = _facade()._host_of_url(raw)
        if host:
            _add(host, "domain", raw)
    for m in _facade()._PLAINTEXT_PATH_RE.finditer(haystack):
        _add(m.group(1), "path", m.group(1))

    if web_name:
        # webName（冒充对象）本身不是端点，但作为线索片段附在第一个端点证据里更有价值；
        # 这里仅记日志，端点抽取已覆盖明文里的真实地址。
        logger.info("[merge] 解密明文含 webName（冒充对象）：%s", web_name)

    return list(found.values())
