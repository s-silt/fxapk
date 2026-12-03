"""后台框架/技术栈指纹研判（纯函数）：把被动采集的服务器 banner 映射到「技术栈 / 后台框架」。

★ 定位与边界：本模块产生**人工复核候选**，不是主体归因或攻击工具。
- 只做：从 shodan **被动采集的服务 banner 指纹**匹配 ``rules/exposure.yaml`` 的技术栈
  规则 → 识别「这台服务器是什么栈 / 什么后台框架」（PHP / Laravel / ThinkPHP / Spring / 致远 /
  泛微 / 通达 OA…）。本映射函数自身零网络、零 payload；输入数据由上游第三方查询获得。
- 用途：相同框架十分常见，只能作为待复核的弱候选；不能据此认定同一后端、家族或运营主体。
  仅做识别，不研判漏洞、不给利用方向。

匹配：逐字段·小写子串·任一命中即该条命中（与既有 rules 风格一致）。
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Mapping, Sequence
from typing import Any

from fxapk.core._rd10_response_panel import (
    MAX_ARCHIVED_RESPONSE_RECORDS,
    PanelPaymentModel,
    classify_archived_response as _rd10_classify_archived_response,
    load_default_model as _load_rd10_model,
)
from fxapk.core.registry import load_rules

logger = logging.getLogger(__name__)

_RULES_NAME = "exposure"

#: 指纹字段（须与被动 enrichers 真实输出对齐；规则与主机指纹都按这些键比对）。
_FP_KEYS = ("server", "x_powered_by", "title", "product", "cpe", "cookie", "module")

# 规则只读一次（进程级缓存；YAML 解析失败安全回退空）。
_RULES_LOCK = threading.Lock()
_RULES_CACHE: dict[str, Any] | None = None


def _rules() -> dict[str, Any]:
    global _RULES_CACHE
    with _RULES_LOCK:
        if _RULES_CACHE is None:
            try:
                data = load_rules(_RULES_NAME)
                _RULES_CACHE = data if isinstance(data, dict) else {}
            except Exception:  # noqa: BLE001 — 规则加载失败不得炸主流程
                logger.warning("exposure 规则加载失败，本次按空规则处理", exc_info=True)
                _RULES_CACHE = {}
        return _RULES_CACHE


def _add(fp: dict[str, set[str]], field: str, value: object) -> None:
    if isinstance(value, str) and value.strip():
        fp[field].add(value.strip().lower())


def _add_many(fp: dict[str, set[str]], field: str, value: object) -> None:
    """加入一个字符串或字符串序列；坏字段安全跳过。"""
    if isinstance(value, str):
        _add(fp, field, value)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            _add(fp, field, item)


def build_host_fingerprint(shodan: object) -> dict[str, set[str]]:
    """把一台主机的 shodan **被动 banner** 拍平成小写字符串集合（供规则子串匹配）。

    数据来自 Shodan 已有服务 banner；本函数不联网，但上游查询会把目标标识提交给 Shodan。只接收
    product / http.server / http.title / X-Powered-By / Set-Cookie 名 / cpe / module，坏字段安全跳过。
    """
    sh = shodan if isinstance(shodan, dict) else {}
    fp: dict[str, set[str]] = {k: set() for k in _FP_KEYS}

    for svc in sh.get("services") or []:
        if not isinstance(svc, dict):
            continue
        _add(fp, "product", svc.get("product"))
        _add(fp, "server", svc.get("product"))  # product(如 nginx/Apache) 也作 server 指纹
        _add(fp, "server", svc.get("http_server"))
        _add(fp, "title", svc.get("http_title"))
        _add(fp, "module", svc.get("module"))
        _add_many(fp, "x_powered_by", svc.get("x_powered_by"))
        _add_many(fp, "cookie", svc.get("cookie_names"))
        cpe = svc.get("cpe")
        for c in cpe if isinstance(cpe, list) else [cpe]:
            _add(fp, "cpe", c)

    return fp


#: cookie 名是离散 token，用**精确**匹配（否则 "sessionid" 会子串误命中 "jsessionid"）。其余字段子串匹配。
_EXACT_MATCH_KEYS = frozenset({"cookie"})


def _matches(rule: dict[str, Any], fp: dict[str, set[str]]) -> bool:
    """规则任一指纹字段的任一值命中主机对应字段即算命中。

    cookie 精确匹配（离散 token）；其余字段小写子串匹配（如 "nginx" 命中 "nginx/1.18"）。
    """
    for key in _FP_KEYS:
        needles = rule.get(key)
        if not isinstance(needles, list):
            continue
        haystack = fp.get(key) or set()
        exact = key in _EXACT_MATCH_KEYS
        for n in needles:
            if isinstance(n, str) and n.strip():
                nl = n.strip().lower()
                if exact:
                    if nl in haystack:
                        return True
                elif any(nl in h for h in haystack):
                    return True
    return False


def assess_tech_stack(shodan: object) -> list[dict[str, Any]]:
    """据被动 banner 指纹识别技术栈 / 后台框架，返回 [{name, note}]。绝不抛（坏规则 / 坏字段安全跳过）。

    仅识别栈 / 后台框架，用作人工复核的弱候选；不能单独证明同一后端、家族或运营主体，
    不研判漏洞、不给利用方向。
    """
    rules = _rules()
    fp = build_host_fingerprint(shodan)

    stacks: list[dict[str, Any]] = []
    for rule in rules.get("tech_stack") or []:
        if not isinstance(rule, dict):
            continue
        try:
            if _matches(rule, fp):
                stacks.append({"name": rule.get("name"), "note": rule.get("note")})
        except Exception:  # noqa: BLE001 — 单条规则匹配失败不影响其余
            logger.debug("tech_stack 规则匹配异常，跳过：%r", rule.get("name"), exc_info=True)
    return stacks


def classify_archived_response(
    record: Mapping[str, Any],
    *,
    model: PanelPaymentModel | None = None,
) -> dict[str, Any] | None:
    """对由授权离线调用方显式提供的归档响应元数据或合成夹具做离线 RD10 弱候选分类（零联网）。

    仅输出有界复核元数据（``decision_kind="heuristic_candidate"``、``candidate_strength="weak_candidate"``、
    ``exposure_tier=1``、``can_promote_closure=False``、``network_requests_made=0``）；
    不探测目标、不推断访问路径、不补造缺失 HTTP 状态码、不回显原始值或凭据、不提升闭环状态。
    规则缺失时返回 ``None``。
    """
    return _rd10_classify_archived_response(record, model=model)


def assess_archived_response_candidates(
    records: Sequence[Mapping[str, Any]],
    *,
    model: PanelPaymentModel | None = None,
    max_records: int = MAX_ARCHIVED_RESPONSE_RECORDS,
) -> list[dict[str, Any]]:
    """批量筛选由授权离线调用方显式提供的归档响应元数据或合成夹具中的 RD10 弱候选。

    硬性封顶单次评估条数（不超过 ``MAX_ARCHIVED_RESPONSE_RECORDS``）；不读取通用上下文，
    不补造缺失 HTTP 状态码，不记录或回显主机、路径、原始响应头/体或凭据。
    """
    if (
        not isinstance(records, Sequence)
        or isinstance(records, (str, bytes, bytearray))
        or isinstance(max_records, bool)
        or not isinstance(max_records, int)
        or max_records < 1
    ):
        return []
    record_cap = min(max_records, MAX_ARCHIVED_RESPONSE_RECORDS)
    active = model if model is not None else _load_rd10_model()
    if active is None:
        return []
    candidates: list[dict[str, Any]] = []
    for idx, record in enumerate(records):
        if idx >= record_cap:
            break
        if not isinstance(record, Mapping):
            continue
        try:
            verdict = active.classify_response(record)
        except (TypeError, ValueError, OverflowError, RuntimeError) as exc:
            logger.debug(
                "RD10 离线响应分类跳过记录 #%d（%s）",
                idx,
                type(exc).__name__,
            )
            continue
        if verdict.get("is_candidate"):
            candidates.append(verdict)
    return candidates
