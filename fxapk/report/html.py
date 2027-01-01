"""fxapk.report.html — 用 Jinja2 渲染单文件 HTML 报告。

提供按 LeadCategory 分组、按 confidence 排序的辅助函数，供模板使用。
渲染产物为自包含单文件（CSS 内联），可直接分享给调证人员。
"""

from __future__ import annotations

import importlib.resources
import ipaddress
from copy import deepcopy
from contextlib import ExitStack
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypedDict
from urllib.parse import urlsplit

from fxapk.core import infra
from fxapk.core.coverage import collect_coverage
from fxapk.core.source_status import provider_payload_if_hit
from fxapk.core.visibility import (
    PERSISTED_VISIBILITY_INVALID_NOTE,
    java_recovery_summary,
    java_scan_counts,
    normalize_saved_visibility_level,
    persisted_visibility_containers_valid,
    project_persisted_visibility,
)
from fxapk.core.web_observations import GAP_LABELS, digest_web_observations
from fxapk.core.web_supplement import project_for_digest
from fxapk.core.leads import _overseas_target_coverage, _project_overseas_profiles
from fxapk.report import letters
from fxapk.report.diagnostics import closure_status_for_display
from fxapk.core.models import (
    Confidence,
    Endpoint,
    Finding,
    Lead,
    LeadCategory,
    Report,
)

if TYPE_CHECKING:
    from jinja2 import Environment

_TEMPLATE_NAME = "report.html.j2"

# 单条 Finding 直接铺开的取证依据条数。取全仓生产端已声明的最大证据预算
# （web_evidence 的 20；另有 api_surface 12、repack_identity 6、dns_bypass 5），
# 免得展示层反过来把生产端有意保留的条数截掉——那等于替分析器改主意。
_FINDING_EVIDENCE_PREVIEW = 20

# 连折叠区在内、单条 Finding 在 HTML 里最多渲染多少条。少数 Finding 把跨规则命中全部
# 展平（packing 的规则合并、re_toolkit 的跨 hit 展开），条数理论上不封顶，
# 恶意构造的 ZIP 能把它推到上万条。超出的部分如实标明「只在 report.json 里」。
_FINDING_EVIDENCE_HTML_MAX = 500

# LeadCategory → 中文标签（用于线索清单分组标题）。
CATEGORY_LABELS: dict[LeadCategory, str] = {
    LeadCategory.CRYPTO_RECIPE: "应用层加密配方",
    LeadCategory.WALLET_SECRET: "钱包私钥 / 助记词（高敏·境外链上）",
    LeadCategory.BACKEND_CREDENTIAL: "后端 / 管理凭据（高敏·硬编码）",
    LeadCategory.RUNTIME_CREDENTIAL: "运行时凭据 / 登录态（高敏）",
    LeadCategory.VICTIM_DATA: "落地库受害人物证（高敏）",
    LeadCategory.REMOTE_CONTROL: "无障碍远控目标银行 / 支付（高敏）",
    LeadCategory.ADMIN_PANEL: "后台管理系统线索",
    LeadCategory.FOURTH_PARTY_PAYMENT: "四方支付 / 跑分平台线索",
    LeadCategory.SMS_FORWARDING: "短信 / 验证码转发线索",
    LeadCategory.CARD_MERCHANT: "卡商 / 料商线索",
    LeadCategory.SELF_HOSTED_IM: "自建 IM / C2 信道线索",
    LeadCategory.CONFIG_KEY: "调用插件 / 配置键值",
    LeadCategory.DOMAIN: "域名线索",
    LeadCategory.IP: "IP 线索",
    LeadCategory.SDK_SERVICE: "第三方 SDK / 服务",
    LeadCategory.PAYMENT: "支付 / 资金线索",
    LeadCategory.PACKER: "加固厂商线索",
    LeadCategory.CONTACT: "联系方式线索",
    LeadCategory.SIGNING: "签名 / 开发者线索",
    LeadCategory.CHANNEL: "分发渠道线索",
}

# 调证人员视角下的分组展示顺序（配置键值最高优先，其次资金/SDK/联系方式）。
CATEGORY_ORDER: list[LeadCategory] = [
    LeadCategory.CRYPTO_RECIPE,
    LeadCategory.WALLET_SECRET,
    LeadCategory.BACKEND_CREDENTIAL,
    LeadCategory.RUNTIME_CREDENTIAL,
    LeadCategory.VICTIM_DATA,
    LeadCategory.REMOTE_CONTROL,
    LeadCategory.ADMIN_PANEL,
    LeadCategory.CONFIG_KEY,
    LeadCategory.PAYMENT,
    LeadCategory.FOURTH_PARTY_PAYMENT,
    LeadCategory.CARD_MERCHANT,
    LeadCategory.SDK_SERVICE,
    LeadCategory.CONTACT,
    LeadCategory.SMS_FORWARDING,
    LeadCategory.DOMAIN,
    LeadCategory.IP,
    LeadCategory.SELF_HOSTED_IM,
    LeadCategory.PACKER,
    LeadCategory.SIGNING,
    LeadCategory.CHANNEL,
]

#: 在模板里**有专属区块**的类别。其余一律走「其他线索」统一区块——见
#: :func:`other_lead_groups` 与模板末尾那一节。
#:
#: ★为什么这份名单必须在 Python 侧、且配一条覆盖测试：模板此前是逐个
#:   ``{% if group.category.value == "PAYMENT" %}`` 硬编码挑类别的，于是
#:   :data:`CATEGORY_LABELS` 里定义了标签、:data:`CATEGORY_ORDER` 里排了序的 12 个类别
#:   **在 HTML 报告里一条都不渲染**——实测一份交付报告里 7 条运行时凭据 + 1 条短信转发
#:   线索完全看不见，而后台入口、自建 IM / C2、后端凭据这些同样在漏掉的名单上。
#:   把「谁有专属区块」写成数据，就能用一条测试断言**每个类别都渲染得出来**，
#:   将来新增类别漏接线会直接变红，而不是安静地消失在报告里。
DEDICATED_SECTION_CATEGORIES: frozenset[LeadCategory] = frozenset(
    {
        LeadCategory.CRYPTO_RECIPE,      # ★ 应用层加密配方（专章）
        LeadCategory.CONFIG_KEY,         # ② 调用插件 / 配置键值
        LeadCategory.DOMAIN,             # ③ 高价值域名候选 + ④ 其余通联域名
        LeadCategory.IP,                 # 同上
        LeadCategory.SDK_SERVICE,        # ⑤ 第三方 SDK → 厂商清单
        LeadCategory.PAYMENT,            # ⑥ 支付 / 资金
        LeadCategory.CONTACT,            # ⑥ 联系方式
        # ★SIGNING **不在**这里：⑦ 签名证书那一节渲染的是 ``meta.certificates``，
        #   与 SIGNING 类别的 Lead 是两码事。曾误以为它有专属区块——按值搜索时看着「可见」，
        #   实则只是 lead 的值（证书指纹 / 主体）恰好也出现在证书表里。用独立探针值一测就露馅。
        #   它照常走「其余线索」区块。
    }
)


def other_lead_groups(leads: list[Lead]) -> list[dict[str, Any]]:
    """没有专属区块的类别分组（按 :data:`CATEGORY_ORDER` 排序，空组不返回）。

    这些是**没人替它们单独排版**的线索——后台入口、自建 IM / C2、后端凭据、四方支付、
    短信转发、运行时凭据、钱包私钥…… 它们此前直接不进 HTML 报告。
    """
    return [
        group
        for group in group_leads_by_category(leads)
        if group["category"] not in DEDICATED_SECTION_CATEGORIES
    ]


# advice（调证研判建议）归一化：用于判断是否「建议调证」。
ADVICE_NEED = "建议调证"
ADVICE_SKIP = "无需调证"

# confidence 排序权重：HIGH 在前。
_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}

CONFIDENCE_LABELS: dict[Confidence, str] = {
    Confidence.HIGH: "高",
    Confidence.MEDIUM: "中",
    Confidence.LOW: "低",
}


def _confidence_of(lead: Lead) -> Confidence:
    """容错取出 lead 的 confidence；非法值按 MEDIUM 处理。"""
    conf = lead.confidence
    return conf if isinstance(conf, Confidence) else Confidence.MEDIUM


def sort_leads_by_confidence(leads: list[Lead]) -> list[Lead]:
    """按 confidence 降序（HIGH→LOW）稳定排序。"""
    return sorted(leads, key=lambda lead: _CONFIDENCE_RANK.get(_confidence_of(lead), 1))


def group_leads_by_category(leads: list[Lead]) -> list[dict[str, Any]]:
    """按 LeadCategory 分组、组内按 confidence 排序。

    返回 [{category, label, leads}]，仅含非空分组，按 CATEGORY_ORDER 排列；
    未在 CATEGORY_ORDER 中的分类追加在末尾（保持稳定）。
    """
    buckets: dict[LeadCategory, list[Lead]] = {}
    extras: list[LeadCategory] = []
    for lead in leads:
        cat = lead.category if isinstance(lead.category, LeadCategory) else None
        if cat is None:
            continue
        if cat not in buckets:
            buckets[cat] = []
            if cat not in CATEGORY_ORDER:
                extras.append(cat)
        buckets[cat].append(lead)

    ordered = [c for c in CATEGORY_ORDER if c in buckets] + extras
    groups: list[dict[str, Any]] = []
    for cat in ordered:
        groups.append(
            {
                "category": cat,
                "label": CATEGORY_LABELS.get(cat, cat.value),
                "leads": sort_leads_by_confidence(buckets[cat]),
            }
        )
    return groups


def confidence_label(conf: Confidence | str | None) -> str:
    """confidence → 中文标签（高/中/低），供模板调用。"""
    if isinstance(conf, Confidence):
        return CONFIDENCE_LABELS.get(conf, conf.value)
    if isinstance(conf, str):
        try:
            return CONFIDENCE_LABELS[Confidence(conf)]
        except ValueError:
            return conf
    return ""


def confidence_class(conf: Confidence | str | None) -> str:
    """confidence → CSS 类名（用于上色 badge）。"""
    value = conf.value if isinstance(conf, Confidence) else str(conf or "")
    return f"conf-{value.lower()}" if value else "conf-medium"


_HTML_ENRICHMENT_PROVIDERS: tuple[str, ...] = (
    "whois",
    "rdap",
    "dns",
    "icp",
    "asn",
    "ip_rdap",
    "certs",
    "shodan",
    "dns_records",
)


def _raw_endpoint_enrichment(ep: Endpoint) -> dict[str, Any]:
    """安全取出端点的原始富化字典（供五层 attribution 等派生字段读取）。"""
    return ep.enrichment if isinstance(ep.enrichment, dict) else {}


def _endpoint_enrichment(ep: Endpoint) -> dict[str, Any]:
    """仅提取经 source_status 许可（hit）的端点富化载荷（whois/rdap/dns/icp/asn 等）。"""
    raw = _raw_endpoint_enrichment(ep)
    if not raw:
        return {}
    out: dict[str, Any] = {}
    for provider in _HTML_ENRICHMENT_PROVIDERS:
        payload = provider_payload_if_hit(raw, provider)
        if payload:
            out[provider] = payload
    return out


def _canon_html_key(kind: str, raw: str) -> tuple[str, str]:
    k = kind.strip().lower()
    norm = infra.match_key(k, raw) if k else raw.strip().lower()
    if k == "domain":
        return k, norm.rstrip(".")
    if k == "ip":
        cand = norm.split("%", 1)[0]
        if cand.startswith("[") and cand.endswith("]"):
            cand = cand[1:-1]
        try:
            return k, str(ipaddress.ip_address(cand))
        except ValueError:
            return k, norm
    return k, norm


def build_enrichment_by_endpoint(
    endpoints: list[Endpoint], leads: list[Lead]
) -> dict[str, dict[str, Any]]:
    """建 ``{端点或线索原值: 命中的富化字典}``，对带 ``:port/proto`` 或非压缩 IPv6 的线索回查裸 IP 富化并合并多端点富化。"""
    out: dict[str, dict[str, Any]] = {}
    index: dict[tuple[str, str], dict[str, Any]] = {}
    ep_keys: list[tuple[str, tuple[str, str], str]] = []
    for ep in endpoints:
        value = ep.value if isinstance(ep.value, str) else ""
        if not value:
            continue
        hit = _endpoint_enrichment(ep)
        out.setdefault(value, {})
        if not hit:
            continue
        k, norm_val = _canon_html_key(ep.kind if isinstance(ep.kind, str) else "", value)
        norm_key = (k, norm_val)
        merged = index.setdefault(norm_key, {})
        for prov, payload in hit.items():
            merged.setdefault(prov, payload)
        if not k:
            for guess_kind in ("ip", "domain"):
                _, g_val = _canon_html_key(guess_kind, value)
                g_merged = index.setdefault(("", g_val), {})
                for prov, payload in hit.items():
                    g_merged.setdefault(prov, payload)
        ep_keys.append((value, norm_key, norm_val))

    for value, norm_key, norm_val in ep_keys:
        merged = index.get(norm_key, {})
        if merged:
            cur_val = dict(merged)
            cur_val.update(out.get(value) or {})
            out[value] = cur_val
            if norm_val:
                cur_norm = dict(merged)
                cur_norm.update(out.get(norm_val) or {})
                out[norm_val] = cur_norm

    for lead in leads:
        raw = lead.value if isinstance(lead.value, str) else ""
        category = lead.category.value if isinstance(lead.category, LeadCategory) else ""
        if not raw or not category:
            continue
        cat_lower, key = _canon_html_key(category, raw)
        matched = index.get((cat_lower, key)) or index.get(("", key))
        if matched:
            cur = dict(matched)
            cur.update(out.get(raw) or {})
            out[raw] = cur
    return out


def attribution_by_lead(endpoints: list[Endpoint], leads: list[Lead]) -> dict[str, Any]:
    """建 ``{Lead.value 原样: 该标的的五层归属链视图}``，供模板按 ``lead.value`` 直接查。"""
    index: dict[tuple[str, str], Any] = {}
    for ep in endpoints:
        att = _raw_endpoint_enrichment(ep).get("attribution")
        if not isinstance(att, dict):
            continue
        kind = ep.kind if isinstance(ep.kind, str) else ""
        value = ep.value if isinstance(ep.value, str) else ""
        if not value:
            continue
        if kind.strip():
            index[_canon_html_key(kind, value)] = att
        else:
            for guess_kind in ("ip", "domain"):
                _, g_val = _canon_html_key(guess_kind, value)
                index[("", g_val)] = att

    out: dict[str, Any] = {}
    for lead in leads:
        raw = lead.value if isinstance(lead.value, str) else ""
        category = lead.category.value if isinstance(lead.category, LeadCategory) else ""
        if not raw or not category:
            continue
        cat_lower, key = _canon_html_key(category, raw)
        att = index.get((cat_lower, key)) or index.get(("", key))
        if not isinstance(att, dict):
            continue
        views, remaining = letters.attribution_chain_view(att)
        if views:
            out[raw] = {"ips": views, "remaining": remaining}
    return out


def sni_spans_by_lead(leads: list[Lead]) -> dict[str, Any]:
    """建 ``{Lead.value: SNI 伪装警示的中性字句段}``（无伪装的 lead 不入表）。

    ★``escape`` 传 ``None``：借用的域名来自样本流量（外部数据），但转义由 Jinja2 autoescape
      在渲染时做；此处若再 ``_md_safe`` 一次，报告里会显示 ``music\\.example\\.com`` 那种反斜杠。
      **两个出口都转义，只是转义发生在各自该发生的那一层。**
    """
    out: dict[str, Any] = {}
    for lead in leads:
        raw = lead.value if isinstance(lead.value, str) else ""
        names = getattr(lead, "sni_masquerade", None)
        if not raw or not isinstance(names, list):
            continue
        spans = letters.sni_masquerade_warning_spans(names)
        if spans:
            out[raw] = spans
    return out


def restored_by_lead(leads: list[Lead], meta: dict) -> dict[tuple[str, str], list[str]]:
    """建 ``{(类别, 值): [人工放行的抑制来源...]}``（没被放行过的 lead 不入表）。

    键用 Lead 的**原始** category/value（模板按这个查），匹配则走 restore 的归一化 helper——
    两件事分开，才不会因为模板拿不到归一化后的键而查不到。
    """
    from fxapk.core.restore import restore_index, restored_sources_for

    index = restore_index(meta)
    if not index:
        return {}
    out: dict[tuple[str, str], list[str]] = {}
    for lead in leads:
        sources = restored_sources_for(
            {"category": lead.category.value, "value": lead.value}, index
        )
        if sources:
            out[(lead.category.value, lead.value)] = sorted(sources)
    return out


def split_endpoints(endpoints: list[Endpoint]) -> dict[str, list[Endpoint]]:
    """把端点拆成 domain / ip / url 三类，便于全表分区展示。"""
    out: dict[str, list[Endpoint]] = {"domain": [], "ip": [], "url": []}
    for ep in endpoints:
        kind = (ep.kind or "").lower()
        out.setdefault(kind, [])
        out[kind].append(ep)
    return out


def _advice_of(lead: Lead) -> str:
    """容错取出 lead 的 advice（去空白）。"""
    advice = getattr(lead, "advice", "") or ""
    return advice.strip() if isinstance(advice, str) else ""


def _document_rows(leads: list[Lead]) -> tuple[list[Lead], int]:
    visible = [lead for lead in leads if _advice_of(lead) != ADVICE_SKIP]
    return visible, len(leads) - len(visible)


def advice_label(advice: str | None) -> str:
    """advice → 展示标签；空串显示「待核」。"""
    value = (advice or "").strip() if isinstance(advice, str) else ""
    return value or "待核"


def advice_class(advice: str | None) -> str:
    """advice → CSS 类名（建议调证=醒目红、无需调证=灰、其余=中性）。"""
    value = (advice or "").strip() if isinstance(advice, str) else ""
    if value == ADVICE_NEED:
        return "advice-need"
    if value == ADVICE_SKIP:
        return "advice-skip"
    return "advice-todo"


def split_leads_by_advice(leads: list[Lead]) -> dict[str, list[Lead]]:
    """按 advice 把线索分成「建议调证」/「无需调证」/「其它（待核）」三桶。

    返回 {"need": [...], "skip": [...], "other": [...]}，桶内保持稳定顺序。
    供模板把主控域名（建议调证）与通联域名/IP（无需调证）分区展示。
    """
    out: dict[str, list[Lead]] = {"need": [], "skip": [], "other": []}
    for lead in leads:
        advice = _advice_of(lead)
        if advice == ADVICE_NEED:
            out["need"].append(lead)
        elif advice == ADVICE_SKIP:
            out["skip"].append(lead)
        else:
            out["other"].append(lead)
    return out


def network_leads_by_advice(leads: list[Lead]) -> dict[str, list[Lead]]:
    """抽出 DOMAIN / IP 线索并按 advice 分成主控（建议调证）、待复核与无需调证三桶。"""
    net = [
        lead
        for lead in leads
        if isinstance(lead.category, LeadCategory)
        and lead.category in (LeadCategory.DOMAIN, LeadCategory.IP)
    ]
    buckets = split_leads_by_advice(net)
    review = sort_leads_by_confidence(buckets["other"])
    return {
        "need": sort_leads_by_confidence(buckets["need"]),
        "review": review,
        "other": review,
        "skip": sort_leads_by_confidence(buckets["skip"]),
    }


def _web_lookup_url(value: object) -> str | None:
    """Only absolute HTTP(S) URLs can become clickable report links."""
    if (not isinstance(value, str) or not value or "\\" in value
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        _ = parsed.port
    except ValueError:
        return None
    return value


def _build_environment(template_dir: str) -> Environment:
    """用给定模板目录构造 Jinja2 Environment 并注册自定义 filter。

    template_dir 由 :func:`render_to_string` 经 ``importlib.resources.as_file`` 取得，
    使打包形态（PyInstaller onefile，资源不是真实目录）下仍能定位模板，且保持原有
    FileSystemLoader + autoescape/trim_blocks/lstrip_blocks 行为不变（最小化偏移）。
    """
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(["html", "htm", "xml", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["confidence_label"] = confidence_label
    env.filters["confidence_class"] = confidence_class
    env.filters["advice_label"] = advice_label
    env.filters["advice_class"] = advice_class
    env.filters["web_lookup_url"] = _web_lookup_url
    return env


def finding_evidence_views(findings: list[Finding]) -> list[dict[str, Any]]:
    """把每条 Finding 的取证依据压成「有界展开条目 + 省略计数」，供模板逐行对齐渲染。

    ★为什么要有这个视图：在此之前 ``Finding.evidences`` 在**任何人看得见的出口**都不渲染
      （HTML 的 findings 表只有 id/title/severity/category/description/recommendation，
      digest 只投影 id/severity/title，letters 只读 Lead 不读 Finding），而全仓有 40+ 处
      把关键取证值——绝对路径条目、被劫持的域名、类名、命中片段——**只**写进 evidences。
      值到了对象、到不了人，与本项目反复要防的「信号只写不读」是同一个错。

    ★为什么不是逐个把值搬进 description：那是打地鼠，且每加一个新 Finding 就要重犯一次。

    分三段，因为「没展示」有两种，读报告的人必须能分清：
    ``rows`` 直接铺开、``more_rows`` 收在折叠区里（数据都在页面上），
    而 ``omitted`` 是**连 HTML 都没有、只在 report.json 里**的那部分。

    返回顺序与入参一一对应（模板按 ``loop.index0`` 取），不拿 Finding 的 id 当键——
    同一个 id 可能出现多条。
    """

    def row(evidence: Any) -> dict[str, str]:
        return {
            "source": evidence.source,
            "location": evidence.location,
            "snippet": evidence.snippet,
        }

    views: list[dict[str, Any]] = []
    for finding in findings:
        evidences = list(finding.evidences or [])
        rendered = evidences[:_FINDING_EVIDENCE_HTML_MAX]
        views.append(
            {
                # 键名不能叫 items：Jinja 的点号取属性优先，会取到 dict 自带的 .items 方法。
                "rows": [row(e) for e in rendered[:_FINDING_EVIDENCE_PREVIEW]],
                "more_rows": [row(e) for e in rendered[_FINDING_EVIDENCE_PREVIEW:]],
                "omitted": len(evidences) - len(rendered),
            }
        )
    return views


class _VisibilitySourceView(TypedDict):
    visibility: str
    why: list[str]


class _VisibilityView(TypedDict):
    sources: dict[str, _VisibilitySourceView]
    blocked_claims: list[str]


def _project_visibility(raw: object) -> tuple[_VisibilityView | None, str]:
    """Keep independently readable coverage fields without reading new evidence."""
    if raw is None:
        return None, ""
    if not isinstance(raw, dict):
        return None, PERSISTED_VISIBILITY_INVALID_NOTE
    if not raw:
        return None, ""

    malformed = not persisted_visibility_containers_valid(raw)
    sources: dict[str, _VisibilitySourceView] = {}
    raw_sources = raw.get("sources")
    if isinstance(raw_sources, dict):
        for name, info in raw_sources.items():
            if not isinstance(name, str):
                malformed = True
                continue
            if isinstance(info, str):  # Legacy scalar representation.
                status, why = info, None
            elif isinstance(info, dict):
                status, why = info.get("visibility"), info.get("why")
            else:
                malformed = True
                continue
            reasons: list[str] = []
            if isinstance(why, list):
                reasons = [item for item in why if isinstance(item, str)]
                malformed = malformed or len(reasons) != len(why)
            elif why is not None and why is not False and why != "":
                malformed = True
            level, invalid = normalize_saved_visibility_level(status)
            malformed |= invalid
            sources[name] = {"visibility": level, "why": reasons}

    blocked_claims: list[str] = []
    raw_claims = raw.get("blocked_claims")
    if isinstance(raw_claims, list):
        blocked_claims = [claim for claim in raw_claims if isinstance(claim, str)]
        malformed = malformed or len(blocked_claims) != len(raw_claims)

    view: _VisibilityView = {"sources": sources, "blocked_claims": blocked_claims}
    return view, PERSISTED_VISIBILITY_INVALID_NOTE if malformed else ""


_filesystem_environment = lru_cache(maxsize=4)(_build_environment)


def render_to_string(report: Report, *, review: dict[str, Any] | None = None) -> str:
    """渲染 Report 为 HTML 字符串。

    模板目录用 importlib.resources 锚顶层包 ``fxapk`` 定位（templates/ 是数据目录、
    非子包，故锚 'fxapk'），不依赖 ``Path(__file__)`` 相对路径（exe-ready）。
    ``as_file`` 取得的真实目录仅在 with 作用域内有效，故在作用域内完成 ``template.render``。
    """
    templates_res = importlib.resources.files("fxapk") / "report" / "templates"
    with ExitStack() as stack:
        template_dir = stack.enter_context(importlib.resources.as_file(templates_res))
        build = _filesystem_environment if isinstance(templates_res, Path) else _build_environment
        env = build(str(template_dir))
        template = env.get_template(_TEMPLATE_NAME)
        return _render_template(template, report, review)


def _render_template(template: Any, report: Report, review: dict[str, Any] | None = None) -> str:
    """用已加载的模板对象渲染（提出来便于在 as_file 作用域内调用）。"""
    from fxapk.core.admission import admitted_refs
    from fxapk.core.evidence_scope import (
        evidence_identity,
        lead_evidence_context,
        project_serialized_closure,
        serialized_lead_case_evidence_refs,
    )
    from fxapk.core.leads import quarantine_reference_only_leads
    from fxapk.core.report_io import _evidence_from_dict
    from fxapk.core.upload_config.presentation import (
        filter_upload_report,
        project_findings,
        project_upload,
    )
    from fxapk.report import json as report_json

    from fxapk.report.review import CHANGE_LABELS, FACT_LABELS, GAP_LABELS as REVIEW_GAPS, build_review

    if review is None:
        review = build_review(report_json._to_jsonable(report))
    meta_map: dict[str, Any] = dict(report.meta) if isinstance(report.meta, dict) else {}
    upload_view = project_upload(meta_map)
    report = filter_upload_report(report, upload_view)
    quarantine_reference_only_leads(report.leads, report.endpoints)
    raw_endpoint_refs: dict[tuple[str, str], list[Any]] = {}
    for ep in report.endpoints:
        ep_kind = ep.kind.strip().lower() if isinstance(ep.kind, str) else ""
        if ep_kind in {"domain", "ip"} and isinstance(ep.value, str) and ep.value:
            raw_endpoint_refs.setdefault(
                _canon_html_key(ep_kind, ep.value), []
            ).extend(ep.evidences or [])
    serialized_projection: dict[str, Any] = {
        "leads": [
            {
                "category": lead.raw_category or lead.category.value,
                "value": lead.value,
                "source_refs": [report_json._to_jsonable(ref) for ref in lead.source_refs],
            }
            for lead in report.leads
        ],
        "endpoints": [
            {
                "kind": endpoint.kind,
                "value": endpoint.value,
                "evidences": [
                    report_json._to_jsonable(ref) for ref in endpoint.evidences
                ],
            }
            for endpoint in report.endpoints
        ],
    }
    serialized_projection["meta"] = meta_map
    lead_context = lead_evidence_context(serialized_projection)
    for lead, serialized_lead in zip(
        report.leads, serialized_projection["leads"], strict=True
    ):
        refs = serialized_lead_case_evidence_refs(lead_context, serialized_lead)
        admitted = admitted_refs(refs, "lead_priority")
        if admitted and _advice_of(lead) == ADVICE_NEED:
            lead.source_refs = [_evidence_from_dict(ref) for ref in admitted]
        elif _advice_of(lead) != ADVICE_NEED:
            from fxapk.core.models import EvidenceScope

            # 待复核线索保留全部原始出处；已准入的引用维持原 scope，其余按下方规则降级。
            admitted_ids = {evidence_identity(ref) for ref in admitted}
            preserved = [deepcopy(ev) for ev in lead.source_refs]
            preserved_ids = [
                evidence_identity(report_json._to_jsonable(ev)) for ev in preserved
            ]
            seen_ids = set(preserved_ids)
            for ref in refs:
                ident = evidence_identity(ref)
                if ident not in seen_ids:
                    preserved.append(_evidence_from_dict(ref))
                    preserved_ids.append(ident)
                    seen_ids.add(ident)
            if (
                not preserved
                and isinstance(lead.category, LeadCategory)
                and lead.category in (LeadCategory.DOMAIN, LeadCategory.IP)
            ):
                ep_kind = lead.category.value.lower()
                for ep_ev in raw_endpoint_refs.get(
                    _canon_html_key(ep_kind, lead.value), ()
                ):
                    ident = evidence_identity(report_json._to_jsonable(ep_ev))
                    if ident not in seen_ids:
                        preserved.append(deepcopy(ep_ev))
                        preserved_ids.append(ident)
                        seen_ids.add(ident)
            for ev_item, ident in zip(preserved, preserved_ids, strict=True):
                if (
                    getattr(ev_item, "scope", None) is EvidenceScope.CASE_EVIDENCE
                    and ident not in admitted_ids
                ):
                    ev_item.scope = EvidenceScope.LEGACY_UNSPECIFIED
            lead.source_refs = preserved
        else:
            lead.source_refs = []
    grouped = {g["category"]: g["leads"] for g in group_leads_by_category(report.leads)}
    endpoints = split_endpoints(report.endpoints)
    enrichment_by_endpoint = build_enrichment_by_endpoint(report.endpoints, report.leads)
    raw_overseas_targets = (report.meta or {}).get("overseas_targets") or []
    overseas_targets = _project_overseas_profiles(raw_overseas_targets, report.leads)
    overseas_target_coverage = _overseas_target_coverage(
        report.endpoints, raw_overseas_targets, report.leads
    )
    network_leads = network_leads_by_advice(report.leads)
    from fxapk.core.dex_query import project_dex_handoff, project_dex_query
    from fxapk.core.runtime_diagnostics import project_runtime_diagnostics

    findings = project_findings(report.findings or [], upload_view, serialized=False)
    closure_status = None
    if "closure" in meta_map:
        serialized_projection["meta"] = {"closure": meta_map["closure"]}
        closure = project_serialized_closure(serialized_projection)
        meta_map["closure"] = closure
        closure_status = closure_status_for_display(closure.get("status"))
    dex_query_view = project_dex_query(meta_map)
    dex_query_handoff = project_dex_handoff(meta_map)
    runtime_diagnostics_view = project_runtime_diagnostics(meta_map)
    visibility_view, visibility_warning = _project_visibility(project_persisted_visibility(meta_map))
    positions = {id(lead): i for i, lead in enumerate(report.leads, 1)}
    visible = []
    collapsed = 0
    linked_order = 0
    compared = review.get("comparison", {}).get("status") == "compared_report_values"
    for item in review["items"]:
        pos = item.get("position", 0)
        current = report.leads[pos - 1] if 0 < pos <= len(report.leads) else None
        if current and (current.value != item["value"] or
                        (current.raw_category or current.category.value) != item["category"]):
            current = None
        skipped = bool(current and _advice_of(current) == ADVICE_SKIP) or (
            str(item.get("advice") or "").strip() == ADVICE_SKIP
        )
        if skipped and (not compared or item["change"] == ["unchanged"]):
            collapsed += 1
            continue
        if not skipped:
            linked_order += 1
        visible.append({
            **item, "linked": current is not None and not skipped, "comparison_only": skipped,
            "anchor": f"change-{len(visible) + 1}" if skipped else str(linked_order),
        })
    review = {**review, "items": visible, "collapsed": collapsed}
    return template.render(
        lead_position=lambda lead: positions[id(lead)],
        review=review,
        review_gaps=sorted({code for row in review["items"] for code in row["gaps"]}),
        change_labels=CHANGE_LABELS, fact_labels=FACT_LABELS, gap_labels=REVIEW_GAPS,
        report=report,
        upload_view=upload_view,
        # 没有专属区块的类别（后台入口 / 自建 IM·C2 / 后端凭据 / 四方支付 / 短信转发 …）。
        # 此前它们完全不进 HTML 报告，见 DEDICATED_SECTION_CATEGORIES 的说明。
        other_lead_groups=other_lead_groups(report.leads),
        # 三个信号此前只在 letters 出口露面，报告出口 0 命中（研判发生在读报告那一步，
        # 警示到文书阶段才出现等于迟到）。字句一律取 letters 的中性视图，不另写文案。
        attribution_by_lead=attribution_by_lead(report.endpoints, report.leads),
        attribution_chain_heading=letters.ATTRIBUTION_CHAIN_HEADING,
        shape_uncertain_spans=letters.SHAPE_UNCERTAIN_WARNING_SPANS,
        sni_spans_by_lead=sni_spans_by_lead(report.leads),
        # 人工放行：{(类别, 值): [放行来源...]}。与 letters 共用同一份匹配 helper 与字句，
        # 避免两个出口的口径分叉（分叉即意味着可见性在某个出口上悄悄消失）。
        restored_by_lead=restored_by_lead(report.leads, report.meta or {}),
        manual_restore_warning_text=letters.spans_to_plain(letters.MANUAL_RESTORE_WARNING_SPANS),
        document_rows=_document_rows,
        lead_total=len(report.leads),
        config_key_leads=grouped.get(LeadCategory.CONFIG_KEY, []),
        crypto_recipe_leads=grouped.get(LeadCategory.CRYPTO_RECIPE, []),
        sdk_leads=grouped.get(LeadCategory.SDK_SERVICE, []),
        pay_leads=grouped.get(LeadCategory.PAYMENT, []),
        contact_leads=grouped.get(LeadCategory.CONTACT, []),
        network_leads=network_leads,
        endpoints=endpoints,
        endpoint_total=len(report.endpoints),
        enrichment_by_endpoint=enrichment_by_endpoint,
        meta=meta_map,
        closure_status=closure_status,
        visibility_view=visibility_view,
        visibility_warning=visibility_warning,
        overseas_targets=overseas_targets,
        # overseas_targets 只是 Shodan/CT 命中画像；分母须另从 endpoint 路由面计算，
        # 否则 ASN-only 候选会在 HTML 里消失，「0 条画像」还会被误读成「0 个候选」。
        overseas_target_coverage=overseas_target_coverage,
        # ★覆盖缺口在 meta 里是散落的 <analyzer>_<suffix> 键，模板没法自己筛；
        #   这里按 core/coverage.py 的协议算好传进去（只含非零项）。没有它，
        #   读 HTML 的人看不到「哪些分析器没扫全」，会把 count=0 读成「样本确实没有」。
        coverage_gaps=collect_coverage(report.meta or {}),
        java_scan=java_scan_counts(report.meta),
        java_recovery=java_recovery_summary(report.meta),
        analyzer_status=report.analyzer_status or [],
        enricher_status=report.enricher_status or [],
        findings=findings,
        finding_evidences=finding_evidence_views(findings),
        web_observations_view=(
            digest_web_observations(report.meta.get("web_observations"))
            if isinstance(report.meta, dict) and "web_observations" in report.meta
            else None
        ),
        web_observation_labels=GAP_LABELS,
        web_supplement_view=(
            project_for_digest(report.meta.get("web_supplement"))
            if isinstance(report.meta, dict) and (
                "web_supplement" in report.meta or "web_observation_plan" in report.meta
            )
            else None
        ),
        dex_query_view=dex_query_view,
        dex_query_handoff=dex_query_handoff,
        runtime_diagnostics_view=runtime_diagnostics_view,
    )


def render(report: Report, path: str) -> None:
    """渲染 Report 并写成 UTF-8 HTML 单文件。"""
    html = render_to_string(report)
    out_path = Path(path)
    if out_path.parent and not out_path.parent.exists():
        out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
