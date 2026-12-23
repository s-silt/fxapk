"""Dead-Drop 二级 C2：命令域名回包里新域名的识别、二级 C2 标注与优先级（自 ``fxapk.dynamic.merge`` 拆出）。"""

from __future__ import annotations

import importlib
from typing import Any
from fxapk.dynamic.capture_provenance import (
    scoped_evidence,
)
from fxapk.core import infra
from fxapk.core.models import (
    Confidence,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.dynamic._merge_decrypt import _parse_envelope as _parse_envelope
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.dynamic.merge as _facade_module


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.merge")


# Lead.notes 模板：二级下发关系（标明经回包关系分析浮出、非直连命令域名）。
_DEAD_DROP_SECONDARY_NOTE = (
    "二级下发，经回包关系分析浮出，非直连命令域名——由命令域名 {cmd} 的回包 JSON 携带，"
    "疑似 dead-drop 二级真实 C2（伪装命令域名先合规探测、真后端只在运行时回包出现）。"
)


# Lead.notes 模板：命令域名标与二级 C2 的关系。
_DEAD_DROP_COMMAND_NOTE = (
    "命令域名（dead-drop 一级）：其回包 JSON 携带了疑似二级真实 C2（{secondaries}）；"
    "本域名可能仅作伪装/合规探测，真交易后端走二级下发地址。"
)


# 诚实标注：launch-only 抓不全（横切硬要求，写进二级 C2 Lead.notes）。
_DEAD_DROP_TIMING_NOTE = (
    "时序提示：依赖抓包窗口真触发了命令域名回包，launch-only 抓不全——"
    "二级 C2 需配合人工操作（登录/拉配置）触发命令域名回包后重抓。"
)


def _new_domains_in_response(resp_body: str, cmd_host: str) -> list[str]:
    """从明文响应体抽出与命令域名（请求 host）不同的新域名（http(s) URL host）。去重保序。"""
    req = (cmd_host or "").strip().lower().rstrip(".")
    found: list[str] = []
    seen: set[str] = set()
    for m in _facade()._PLAINTEXT_URL_RE.finditer(resp_body):
        raw = m.group(0).rstrip(".,;)\"'")
        host = _host_of_url(raw)
        if not host:
            continue
        host = host.strip().lower().rstrip(".")
        if not host or host == req or host in seen:
            continue
        seen.add(host)
        found.append(host)
    return found


def _unique_secondaries(relations: dict[str, list[str]]) -> list[str]:
    """汇总所有命令域名回包里浮出的二级 C2 域名（跨命令域名去重保序）。"""
    out: list[str] = []
    seen: set[str] = set()
    for secs in relations.values():
        for d in secs:
            if d not in seen:
                seen.add(d)
                out.append(d)
    return out


def _mark_secondary_c2_leads(
    report: Report, relations: dict[str, list[str]], runtime_seen: set[str]
) -> int:
    """给浮出的二级 C2 域名 Lead 标 secondary（notes + 高可信），**不改 advice**。返回标记数。

    每个二级 C2 找到对应 DOMAIN Lead（merge_runtime_endpoints 已产/已有）：追加二级下发 notes
    + launch-only 诚实标注；若该域名在 dead-drop 端点**并入前**就已是运行时端点（``runtime_seen``
    快照，真实连过）→ 升 Confidence.HIGH。advice 一律不动（终判归 infra 分级，避免误杀/误升）。

    Args:
        runtime_seen: **并入前**的运行时端点 value 快照（由调用方在 merge_runtime_endpoints 之前
            取好传入）。绝不在此就地重算——dead-drop 自身派生端点 source 也 startswith("runtime")，
            并入后再算会把每个二级 C2 恒判 is_runtime_seen → 恒升 HIGH（时序 bug）。
    """
    # 二级 C2 → 携带它的命令域名集合（用于 notes 标关系）。
    carriers: dict[str, list[str]] = {}
    for cmd, secs in relations.items():
        for d in secs:
            carriers.setdefault(d, [])
            if cmd and cmd not in carriers[d]:
                carriers[d].append(cmd)

    existing_keys = {(l.category.value, l.value) for l in report.leads}
    marked = 0
    for domain, cmds in carriers.items():
        lead = next(
            (l for l in report.leads
             if l.category == LeadCategory.DOMAIN and l.value == domain),
            None,
        )
        if lead is None:
            # 二级 C2 已并端点但无 Lead（如它本就已是 runtime 端点，merge_runtime_endpoints
            # 视其为"已覆盖"而不产 Lead）→ 补一条最小 DOMAIN Lead，advice 走 infra（不强升）。
            advice, _reason = infra.classify_domain(domain)
            lead = Lead(
                category=LeadCategory.DOMAIN,
                value=domain,
                confidence=Confidence.MEDIUM,
                advice=advice,
                source_refs=[
                    scoped_evidence(
                        # 内容推导值 → runtime-derived（不授 observed-contact，见 _RUNTIME_DERIVED_SOURCE）。
                        source=_facade()._RUNTIME_DERIVED_SOURCE,
                        location="runtime-deaddrop",
                        snippet=f"回包关系分析浮出二级 C2：{domain}",
                    )
                ],
            )
            key = (LeadCategory.DOMAIN.value, domain)
            if key not in existing_keys:
                existing_keys.add(key)
                report.leads.append(lead)
        cmd_label = "、".join(cmds) if cmds else "（未知命令域名）"
        note = _DEAD_DROP_SECONDARY_NOTE.format(cmd=cmd_label)
        # 追加二级下发关系 + 诚实标注（保留原 notes，幂等：已标过不重复）。
        if "二级下发" not in lead.notes:
            lead.notes = f"{lead.notes}；{note} {_DEAD_DROP_TIMING_NOTE}".lstrip("；")
        # 二级 C2 在 dead-drop 端点并入前就已被运行时实连（runtime_seen 快照）→ 高可信（不改 advice）。
        if domain in runtime_seen:
            lead.confidence = Confidence.HIGH
        marked += 1
    return marked


def _note_command_domains(report: Report, relations: dict[str, list[str]]) -> int:
    """命令域名（发起请求那个）保留并在 notes 标与二级 C2 的关系。返回标注的命令域名数。

    命令域名 Lead 若不存在（其端点可能未被并入）→ 产一条最小 DOMAIN Lead（advice 由 infra 判）。
    **不改 advice 终判**：命令域名 advice 仍由 infra 分级决定。
    """
    existing_keys = {(l.category.value, l.value) for l in report.leads}
    noted = 0
    for cmd, secs in relations.items():
        if not cmd or not secs:
            continue
        lead = next(
            (l for l in report.leads
             if l.category == LeadCategory.DOMAIN and l.value == cmd),
            None,
        )
        if lead is None:
            # 命令域名没有现成 Lead：补一条最小 DOMAIN Lead（advice 走 infra，不强升）。
            advice, _reason = infra.classify_domain(cmd)
            lead = Lead(
                category=LeadCategory.DOMAIN,
                value=cmd,
                confidence=Confidence.MEDIUM,
                advice=advice,
                source_refs=[
                    scoped_evidence(
                        source=_facade()._RUNTIME_SOURCE,
                        location="runtime-deaddrop",
                        snippet=f"命令域名（dead-drop 一级）：{cmd}",
                    )
                ],
            )
            key = (LeadCategory.DOMAIN.value, cmd)
            if key not in existing_keys:
                existing_keys.add(key)
                report.leads.append(lead)
        note = _DEAD_DROP_COMMAND_NOTE.format(secondaries="、".join(secs))
        if "命令域名（dead-drop 一级）" not in lead.notes:
            lead.notes = f"{lead.notes}；{note}".lstrip("；")
        noted += 1
    return noted


def _prioritize_secondary_c2(report: Report, secondary_domains: list[str]) -> None:
    """调高二级 C2 排序：把浮出的 secondary C2 Lead 稳定前移到线索清单最前（优先级）。

    稳定排序：secondary C2 之间保持原相对顺序，其余 Lead 亦保持原相对顺序——只把 secondary
    整体提到前面，不打乱其它线索。dead-drop 只调排序、不改 advice/类别。
    """
    sec_set = set(secondary_domains)
    front = [
        l for l in report.leads
        if l.category == LeadCategory.DOMAIN and l.value in sec_set
    ]
    rest = [l for l in report.leads if l not in front]
    report.leads[:] = front + rest


#: ``_walk_json_strings`` 迭代遍历的深度上限（与 cryptohook._walk_strings 同口径）：
#: 更深分支直接跳过——深到这里的结构对端点抽取无意义，且递归实现会撞
#: RecursionError 让整个解密合并阶段被跳过。
_WALK_JSON_STRINGS_MAX_DEPTH = 256


def _walk_json_strings(obj: Any, key: str = "") -> tuple[list[tuple[str, str]], bool]:
    """迭代收集 JSON 里的 (key, str_value) 对（与 cryptohook._walk_strings 同范式）。

    ★不用递归：攻击者可在明文里放几百层嵌套 JSON。显式栈 + 深度上限，子节点
    逆序入栈以保持与递归版一致的 DFS 产出顺序。

    返回 ``(pairs, truncated)``：``truncated`` 表示有分支因超深度上限被跳过——
    调用方须把原文并入降级扫描，避免深层端点静默丢失。
    """
    out: list[tuple[str, str]] = []
    truncated = False
    stack: list[tuple[Any, str, int]] = [(obj, key, 0)]
    while stack:
        node, k, depth = stack.pop()
        if isinstance(node, dict):
            if depth >= _WALK_JSON_STRINGS_MAX_DEPTH:
                truncated = True
                continue
            for ck, cv in reversed(list(node.items())):
                stack.append((cv, str(ck), depth + 1))
        elif isinstance(node, list):
            if depth >= _WALK_JSON_STRINGS_MAX_DEPTH:
                truncated = True
                continue
            for item in reversed(node):
                stack.append((item, k, depth + 1))
        elif isinstance(node, str):
            out.append((k, node))
    return out, truncated


def _host_of_url(url: str) -> str:
    """从 URL 取 host（不含端口/路径）。解析失败 → 空串。"""
    from urllib.parse import urlsplit

    try:
        netloc = urlsplit(url).netloc
    except ValueError:
        return ""
    host = netloc.split("@")[-1].split(":")[0]
    return host if "." in host else ""
