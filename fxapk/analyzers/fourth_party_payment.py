"""Offline detection of candidate payment gateways.

Merchant onboarding, gateway paths and settlement words also occur in ordinary
commerce. Only evidence already meeting the existing gateway/domain criteria
AND a nearby, specific runner/OTC marker for that same endpoint may retain a
high-priority clue. This bounded text window is not a merchant binding, proof of settlement, or attribution.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fxapk.analyzers._common import (
    collect_dex_strings,
    compile_rule_regex,
    scan_text_resources,
    str_or_empty,
    truncate,
    url_path_of,
)
from fxapk.core import infra
from fxapk.core._rd10_response_panel import (
    MAX_ARCHIVED_RESPONSE_RECORDS,
    PanelPaymentModel,
    classify_archived_response as _rd10_classify_archived_response,
    load_default_model as _load_rd10_model,
)
from fxapk.core.models import AnalyzerResult, Confidence, Evidence, Lead, LeadCategory
from fxapk.core.registry import BaseAnalyzer, load_rules
from fxapk.core.textutil import as_str_list, host_from_url, host_is_private, strip_url_tail

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_RULES_NAME = "fourth_party_payment"
_MAX_DEX_STRINGS = 1_000_000
# 单个文本资源读取上限（避免极端大文件拖慢 / 撑内存；H5 bundle 通常远小于此）。
_MAX_RESOURCE_BYTES = 4_000_000
# 文本资源扫描总字节预算（dex 已覆盖代码内 URL；超出即停，防大样本拖慢）。
_MAX_TOTAL_RESOURCE_BYTES = 64_000_000
# snippet 截断长度。
_SNIPPET_MAX = 200
# 「就近共现」窗口：取 URL 出现位置前后各 ~200 字符内的文本来判该 host 的关键词，
# 避免整文件（H5/JS 单段）任意处一个关键词污染文件内所有 host → 误升强档。
_KEYWORD_WINDOW = 200

# 有界 URL 提取正则（字符类、无嵌套量词 → 线性、无 ReDoS）。
# Abstain from elevation on any deception wording, including generic warnings.
_CAUTION = re.compile(r"[骗诈]|警惕|谨防|请勿|提醒|警示|科普|示例|不支持|禁止|"
                      r"do not|warning|example|training", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}\\]+", re.IGNORECASE)

# 已知正规支付 SDK / 网关品牌关键字（host 子串命中即不视为四方 / 跑分）。这些是合规
# 三方支付，调证落点是机构本身（payment.py 已覆盖），不属于本分析器的灰产收单范畴。
_LEGIT_PAYMENT_HOST_MARKERS: tuple[str, ...] = (
    "alipay", "alipayobjects", "mypay",  # 支付宝
    "wechat", "weixin", "tenpay", "wxpay", "tenpayapp",  # 微信支付
    "unionpay", "95516", "chinapay",  # 银联 / 中国银联
    "stripe", "paypal", "adyen", "braintree", "checkout.com",  # 海外
    "square", "razorpay", "payu", "worldpay",
    "applepay", "googlepay",
    "qcloud", "aliyun", "myqcloud", "aliyuncs",  # 云厂商（网关托管基础设施）
)

_DEFAULT_WHERE = "第四方 / 聚合支付平台 / 收单机构 / 支付公司"
_MAX_FP_CANDIDATES = 32
_RD10_TARGET_LABEL = "fourth_party_payment_candidate"


@dataclass
class _EndpointPattern:
    """单条支付网关 URL 识别规则（host_regex 命中 host，path_regex 命中 path，
    param_regex 命中整段 URL 里的支付参数如 mch_id / payKey）。"""

    id: str
    title: str
    path_re: re.Pattern[str] | None = None
    host_re: re.Pattern[str] | None = None
    param_re: re.Pattern[str] | None = None


@dataclass
class _Hit:
    """单个支付网关 host 的命中累积。"""

    host: str
    host_advice: str
    endpoint_titles: set[str] = field(default_factory=set)
    keyword_titles: set[str] = field(default_factory=set)
    specific_at_endpoint: bool = False
    sample_url: str = ""
    sample_source: str = "dex"
    sample_location: str = ""

    @property
    def has_endpoint(self) -> bool:
        return bool(self.endpoint_titles)

    @property
    def has_keyword(self) -> bool:
        return bool(self.keyword_titles)


class FourthPartyPaymentAnalyzer(BaseAnalyzer):
    """识别四方支付 / 跑分平台，产出 category=FOURTH_PARTY_PAYMENT 的调证线索。"""

    name: str = "fourth_party_payment"
    meta_key_categories = {
        'dex_strings_truncated': 'coverage',
        'fourth_party_payment_count': 'record',
        # 资源面覆盖缺口：让 count=0 能区分「确实没有」与「没扫全」。
        'fourth_party_payment_list_failed': 'coverage',
        'fourth_party_payment_read_failed': 'coverage',
        'fourth_party_payment_oversize_skipped': 'coverage',
        'fourth_party_payment_budget_exhausted': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []  # URL / 文本通用（dex/H5），缺数据自然空跑

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)

        endpoints, keywords, specific, evidence_to_obtain, where_to_request = self._load_rules()
        if not endpoints and not keywords:
            logger.info("[%s] 无可用四方支付识别规则，跳过", self.name)
            result.meta["fourth_party_payment_count"] = 0
            return result

        hits: dict[str, _Hit] = {}

        # 1) DEX 字符串（代码内硬编码网关 URL / 中文黑话）。
        _ok, dex_strings = collect_dex_strings(ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result)
        for s in dex_strings:
            self._scan_text(s, "dex", "dex_strings", endpoints, keywords, specific, hits)

        # 2) 文本资源（H5 / JS / json / xml 里的接口地址与文案）。
        resource_coverage = self._scan_resources(ctx, endpoints, keywords, specific, hits)
        # 只写实际发生的覆盖缺口；缺失键即「没发生过这类缺口」（见 core/coverage.py 的约定）。
        # ★键名写成字面量而非 coverage_meta_key(self.name, ...) 动态拼：meta_scan 契约要求
        #   「声明的键」与「代码里静态可见的写入」双向对齐，动态拼键会让扫描器只看到 <dynamic>、
        #   等于绕过整套契约。字面量虽啰嗦，但护栏能核。
        for suffix, value in resource_coverage.items():
            if suffix == "list_failed":
                result.meta["fourth_party_payment_list_failed"] = value
            elif suffix == "read_failed":
                result.meta["fourth_party_payment_read_failed"] = value
            elif suffix == "oversize_skipped":
                result.meta["fourth_party_payment_oversize_skipped"] = value
            elif suffix == "budget_exhausted":
                result.meta["fourth_party_payment_budget_exhausted"] = value

        for host, hit in sorted(hits.items()):
            try:
                lead = self._build_lead(hit, evidence_to_obtain, where_to_request)
            except Exception:
                # 单条 lead 构造异常不应炸整个 analyze：跳过本条，保其余与整体返回。
                logger.exception("[%s] 构造四方支付线索失败，跳过：%s", self.name, host)
                continue
            if lead is not None:
                result.leads.append(lead)

        result.meta["fourth_party_payment_count"] = len(result.leads)
        if result.leads:
            logger.info(
                "[%s] 识别四方 / 跑分支付平台 %d 个：%s",
                self.name,
                len(result.leads),
                "、".join(sorted(lead.value for lead in result.leads)),
            )
        return result

    # ------------------------------------------------------------------
    # 扫描
    # ------------------------------------------------------------------

    def _scan_text(
        self,
        text: str,
        source: str,
        location: str,
        endpoints: list[_EndpointPattern],
        keywords: list[re.Pattern[str]],
        specific: frozenset[str],
        hits: dict[str, _Hit],
    ) -> None:
        """从一段文本里抽支付网关 URL → 命中累积到 hits（按 host 去重）；
        关键词按「就近共现」判定——只取该 URL 出现位置前后 ~``_KEYWORD_WINDOW`` 字符
        （即同一行 / 相邻文本）内的跑分 / 代收代付中文关键词叠加给该 host，避免整文件
        （H5/JS 单段）任意处一个关键词污染文件内所有 host 而误升强档。绝不抛。

        dex 字符串通常一行一 URL，整段即窗口内，行为与逐行扫描一致。"""
        if not text or "://" not in text:
            return
        try:
            for m in _URL_RE.finditer(text):
                url = strip_url_tail(m.group(0))
                host = host_from_url(url)
                if not host or host_is_private(host):
                    continue
                if self._is_legit_payment_host(host):
                    continue  # 已知正规支付 SDK / 网关，非四方 / 跑分
                matched = self._match_endpoint(url, host, endpoints)
                keyword_titles = self._keywords_near(text, m.start(), m.end(), keywords)
                if matched is None and not keyword_titles:
                    continue
                advice, _reason = infra.classify_domain(host)
                if advice == infra.ADVICE_SKIP:
                    continue  # 已知第三方基础设施 / 库内置站点，非调证落点
                hit = hits.get(host)
                if hit is None:
                    hit = _Hit(
                        host=host,
                        host_advice=advice,
                        sample_url=url,
                        sample_source=source,
                        sample_location=location,
                    )
                    hits[host] = hit
                if matched is not None:
                    if not hit.has_endpoint:  # 升级为带端点证据的样本
                        hit.sample_url, hit.sample_source, hit.sample_location = url, source, location
                    hit.endpoint_titles.add(matched)
                hit.keyword_titles.update(keyword_titles)
                # A second URL, generic merchant vocabulary, or a reference from a
                # different member must not supply the missing half of this observation.
                if matched and keyword_titles and not hit.specific_at_endpoint:
                    before = text[max(0, m.start() - _KEYWORD_WINDOW):m.start()]
                    after = text[m.end():m.end() + _KEYWORD_WINDOW]
                    if (
                        "://" not in before and "://" not in after
                        and not _CAUTION.search(before + " " + after)
                        and any(term in before or term in after for term in specific)
                    ):
                        hit.specific_at_endpoint = True
                        hit.sample_url, hit.sample_source, hit.sample_location = url, source, location
        except Exception:
            logger.exception("[%s] 扫描文本支付网关失败：%s", self.name, location)

    def _scan_resources(
        self,
        ctx: "AnalysisContext",
        endpoints: list[_EndpointPattern],
        keywords: list[re.Pattern[str]],
        specific: frozenset[str],
        hits: dict[str, _Hit],
    ) -> dict[str, int]:
        """扫描 APK 内文本资源（H5/JS/json/xml）里的支付网关 URL 与中文黑话。绝不抛。"""
        return scan_text_resources(
            ctx,
            self.name,
            lambda text, path: self._scan_text(text, "resource", path, endpoints, keywords, specific, hits),
            max_bytes=_MAX_RESOURCE_BYTES,
            max_total_bytes=_MAX_TOTAL_RESOURCE_BYTES,
        )

    @staticmethod
    def _is_legit_payment_host(host: str) -> bool:
        """host 是否命中已知正规支付 SDK / 网关品牌关键字（合规三方，非四方 / 跑分）。"""
        h = host.lower()
        return any(marker in h for marker in _LEGIT_PAYMENT_HOST_MARKERS)

    @staticmethod
    def _match_keywords(text: str, keywords: list[re.Pattern[str]]) -> set[str]:
        """返回 text 命中的跑分 / 代收代付中文关键词正则名集合（pattern 文档串作标题）。"""
        titles: set[str] = set()
        for kw in keywords:
            if kw.search(text):
                titles.add(kw.pattern)
        return titles

    @classmethod
    def _keywords_near(
        cls,
        text: str,
        url_start: int,
        url_end: int,
        keywords: list[re.Pattern[str]],
    ) -> set[str]:
        """「就近共现」：只在 URL 命中区间前后各 ``_KEYWORD_WINDOW`` 字符的窗口内匹配关键词。

        多 host 的整文件（H5/JS）里，仅靠文件别处存在某关键词不再能把本 host 升强档；
        dex 字符串一行一 URL，窗口覆盖整行，行为不变。"""
        lo = max(0, url_start - _KEYWORD_WINDOW)
        hi = min(len(text), url_end + _KEYWORD_WINDOW)
        return cls._match_keywords(text[lo:hi], keywords)

    @staticmethod
    def _path_of(url: str) -> str:
        """取 URL 中 host 之后的 path（含起始 ``/``）；无 path → 空串。"""
        return url_path_of(url)

    def _match_endpoint(
        self, url: str, host: str, endpoints: list[_EndpointPattern]
    ) -> str | None:
        """返回首条命中的支付网关 URL 规则标题；都不命中 → None。"""
        path = self._path_of(url)
        for p in endpoints:
            if p.host_re is not None and p.host_re.search(host):
                return p.title
            if p.path_re is not None and path and p.path_re.search(path):
                return p.title
            if p.param_re is not None and p.param_re.search(url):
                return p.title
        return None

    # ------------------------------------------------------------------
    # 出线索
    # ------------------------------------------------------------------

    def _build_lead(
        self, hit: _Hit, evidence_to_obtain: list[str], where_to_request: str
    ) -> Lead | None:
        """强档（端点 + 同一局部的专属词 + host 建议调证）→ HIGH·建议调证；其余 → MEDIUM·待核。

        仅在同段文本里既无端点又无关键词时不会进到这里（_scan_text 已过滤）；
        防御性兜底：两类信号皆空 → 不出线索。
        """
        if not hit.has_endpoint and not hit.has_keyword:
            return None
        strong = hit.specific_at_endpoint and hit.host_advice == infra.ADVICE_INVESTIGATE
        if strong:
            confidence = Confidence.HIGH
            advice = infra.ADVICE_INVESTIGATE
        else:
            confidence = Confidence.MEDIUM
            advice = infra.ADVICE_REVIEW
        ev = Evidence(
            source=hit.sample_source,
            location=hit.sample_location,
            snippet=truncate(hit.sample_url, _SNIPPET_MAX),
            provenance={"payment_keyword_tier": (
                "specific_runner_or_otc_indicator" if hit.specific_at_endpoint else "generic_payment_indicator"
            )},
        )
        return Lead(
            category=LeadCategory.FOURTH_PARTY_PAYMENT,
            value=hit.host,
            subject=None,
            where_to_request=where_to_request,
            evidence_to_obtain=list(evidence_to_obtain),
            confidence=confidence,
            source_refs=[ev],
            notes=self._notes(hit),
            advice=advice,
        )

    @staticmethod
    def _notes(hit: _Hit) -> str:
        parts: list[str] = []
        if hit.endpoint_titles:
            parts.append("支付网关特征：" + "、".join(sorted(hit.endpoint_titles)))
        if hit.keyword_titles:
            parts.append("支付关键词：" + "、".join(sorted(hit.keyword_titles)))
        if hit.specific_at_endpoint:
            parts.append("同一网关附近出现专属业务词，仅作静态候选。")
        else:
            parts.append("普通收单、商户词或未绑定线索，不推断平台属性。")
        return "；".join(parts)

    # ------------------------------------------------------------------
    # 规则加载
    # ------------------------------------------------------------------

    def _load_rules(
        self,
    ) -> tuple[list[_EndpointPattern], list[re.Pattern[str]], frozenset[str], list[str], str]:
        data = load_rules(_RULES_NAME)
        if not isinstance(data, dict):
            if data:
                logger.warning("[%s] 规则顶层应为 dict，实际 %s", self.name, type(data).__name__)
            return [], [], frozenset(), [], _DEFAULT_WHERE

        evidence_to_obtain = as_str_list(data.get("evidence_to_obtain"))
        where_to_request = str_or_empty(data.get("where_to_request")) or _DEFAULT_WHERE

        endpoints = self._parse_endpoints(data.get("endpoint_patterns"))
        keywords = self._parse_keywords(data.get("keyword_patterns"))
        # This extra necessary condition only narrows the existing HIGH route.
        raw = data.get("specific_business_markers")
        specific = frozenset(raw) if (
            isinstance(raw, list) and 0 < len(raw) <= 64
            and all(type(term) is str and 2 <= len(term) <= 64 for term in raw)
        ) else frozenset()
        return endpoints, keywords, specific, evidence_to_obtain, where_to_request

    def _parse_endpoints(self, raw: object) -> list[_EndpointPattern]:
        if not isinstance(raw, list):
            if raw is not None:
                logger.warning(
                    "[%s] endpoint_patterns 字段应为 list，实际 %s", self.name, type(raw).__name__
                )
            return []
        out: list[_EndpointPattern] = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("id")
            if not isinstance(pid, str) or not pid.strip():
                logger.warning("[%s] 跳过缺 id 的支付端点规则：%r", self.name, entry)
                continue
            path_re = self._compile(entry.get("path_regex"), pid)
            host_re = self._compile(entry.get("host_regex"), pid)
            param_re = self._compile(entry.get("param_regex"), pid)
            if path_re is None and host_re is None and param_re is None:
                logger.warning(
                    "[%s] 跳过无 path/host/param_regex 的支付端点规则：%s", self.name, pid
                )
                continue
            out.append(
                _EndpointPattern(
                    id=pid.strip(),
                    title=str_or_empty(entry.get("title")) or pid.strip(),
                    path_re=path_re,
                    host_re=host_re,
                    param_re=param_re,
                )
            )
        return out

    def _parse_keywords(self, raw: object) -> list[re.Pattern[str]]:
        if not isinstance(raw, list):
            if raw is not None:
                logger.warning(
                    "[%s] keyword_patterns 字段应为 list，实际 %s", self.name, type(raw).__name__
                )
            return []
        out: list[re.Pattern[str]] = []
        for entry in raw:
            pat = entry if isinstance(entry, str) else None
            if pat is None and isinstance(entry, dict):
                pat = entry.get("regex") if isinstance(entry.get("regex"), str) else None
            if not isinstance(pat, str) or not pat.strip():
                logger.warning("[%s] 跳过无效关键词规则：%r", self.name, entry)
                continue
            compiled = self._compile(pat, pat)
            if compiled is not None:
                out.append(compiled)
        return out

    def _compile(self, pattern: object, pid: str) -> re.Pattern[str] | None:
        return compile_rule_regex(pattern, self.name, pid)

    # ------------------------------------------------------------------
    # 离线归档响应弱分类（RD10：仅接收显式传入的授权归档元数据或合成夹具）
    # ------------------------------------------------------------------

    @staticmethod
    def classify_archived_response(
        record: Mapping[str, Any],
        *,
        model: PanelPaymentModel | None = None,
    ) -> dict[str, Any] | None:
        """对单条由授权离线调用方显式提供的归档响应元数据或合成夹具做 RD10 支付网关弱候选分类。"""
        verdict = _rd10_classify_archived_response(record, model=model)
        if verdict is None:
            return None
        return {
            **verdict,
            "matches_fourth_party_payment_candidate": (
                verdict["predicted_label"] == _RD10_TARGET_LABEL and verdict["is_candidate"]
            ),
        }

    @staticmethod
    def classify_archived_responses(
        records: Sequence[Mapping[str, Any]],
        *,
        model: PanelPaymentModel | None = None,
        max_records: int = MAX_ARCHIVED_RESPONSE_RECORDS,
    ) -> list[dict[str, Any]]:
        """批量筛选由授权离线调用方显式提供的归档响应元数据中的支付网关弱候选（硬性封顶，零联网）。

        不自动扫描通用上下文中的文件，不补造缺失 HTTP 状态码，不记录或回显主机、路径、原始头体或凭据。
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
            if idx >= record_cap or len(candidates) >= _MAX_FP_CANDIDATES:
                break
            if not isinstance(record, Mapping):
                continue
            try:
                verdict = active.classify_response(record)
            except (TypeError, ValueError, OverflowError, RuntimeError) as exc:
                logger.debug(
                    "[fourth_party_payment] RD10 离线响应分类跳过记录 #%d（%s）",
                    idx,
                    type(exc).__name__,
                )
                continue
            if (
                verdict.get("is_candidate")
                and verdict.get("predicted_label") == _RD10_TARGET_LABEL
            ):
                candidates.append(
                    {
                        **verdict,
                        "matches_fourth_party_payment_candidate": True,
                    }
                )
        return candidates
