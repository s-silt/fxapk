"""Detect candidate SMS forwarding indicators in static analysis.

Rule-based text and webhook findings are advisory clues, not authorization to
confirm RD6. The DEX string pool has no class or target binding and supplies
at most weak receive-side evidence. Warning clauses are excluded before scan,
and unrelated strings or resource members cannot promote a telephone number.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from fxapk.analyzers._common import (
    collect_dex_strings,
    compile_rule_regex,
    present_tokens,
    scan_text_resources,
    str_or_empty,
    truncate,
    url_path_of,
)
from fxapk.core import infra
from fxapk.core.models import AnalyzerResult, Confidence, Evidence, Lead, LeadCategory
from fxapk.core.registry import BaseAnalyzer, load_rules
from fxapk.core.textutil import as_str_list, host_from_url, host_is_private, strip_url_tail

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_RULES_NAME = "sms_forwarding"
_MAX_DEX_STRINGS = 1_000_000
# 单个文本资源读取上限（避免极端大文件拖慢 / 撑内存）。
_MAX_RESOURCE_BYTES = 4_000_000
# 文本资源扫描总字节预算（超出即停，防大样本拖慢）。
_MAX_TOTAL_RESOURCE_BYTES = 64_000_000

# 有界 URL 提取正则（字符类、无嵌套量词 → 线性、无 ReDoS）。
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}\\]+", re.IGNORECASE)

# Educational/negative directives are not observations. Split on sentence boundaries
# (not URL punctuation or the colon following a warning heading).
_SENTENCE_END_RE = re.compile(r"[。！？；\r\n]+|[.!?;](?=\s|$)")
_WARNING_RE = re.compile(
    r"(?:防骗(?:提醒|提示|指南)|反诈(?:提醒|提示|宣传)|安全(?:提醒|提示|警告)|"
    r"请勿|切勿|不要|不得|禁止|严禁|不应|不可以|不能|勿将|勿把|"
    r"\b(?:do\s+not|don't|never|anti[- ]?fraud\s+(?:warning|notice|tip)|"
    r"security\s+(?:warning|notice|tip))\b)",
    re.IGNORECASE,
)
# Suppress an example immediately following an educational warning, including
# consecutive labeled/example URL clauses. Resume on a non-example clause.
_WARNING_EXAMPLE_RE = re.compile(
    r"^[\s\"'【\[(]*(?:(?:<(?:code|pre)>\s*)?https?://|例如|示例|举例|例[:：]|如[:：]|"
    r"for\s+example\b|examples?\b|e\.g\b)",
    re.IGNORECASE,
)
_DEFAULT_WHERE = "短信转发平台 / 接收手机号归属运营商 / 转发目标平台"

# 证据档位（与 admin_panel 一致：high → HIGH·建议调证；review → MEDIUM·待核）。
_TIER_HIGH = "high"
_TIER_REVIEW = "review"


@dataclass
class _KeywordRule:
    """单条转发关键词规则（在文本里按子串出现即命中）。"""

    id: str
    title: str
    tier: str  # "high" | "review"
    keywords: list[str] = field(default_factory=list)


@dataclass
class _ComboRule:
    """短信接收 + 上传/转发组合规则（dex 方法 token 词边界匹配；两组都命中才触发）。"""

    id: str
    title: str
    receive_tokens: list[str] = field(default_factory=list)  # 任一命中 = 命中"接收短信"
    forward_tokens: list[str] = field(default_factory=list)  # 任一命中 = 命中"上传/转发"


@dataclass
class _Rules:
    """规整后的规则集合 + 配置。"""

    keywords: list[_KeywordRule] = field(default_factory=list)
    combos: list[_ComboRule] = field(default_factory=list)
    webhook_host_re: re.Pattern[str] | None = None  # forward webhook host 指纹（如 telegram）
    webhook_path_re: re.Pattern[str] | None = None  # forward webhook path 指纹（如 /bot<token>/sendMessage）
    sender_whitelist: list[str] = field(default_factory=list)  # 正规短信发送 SDK 标识（FP 排除）
    evidence_to_obtain: list[str] = field(default_factory=list)
    where_to_request: str = _DEFAULT_WHERE
    all_keywords: tuple[str, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        if not self.all_keywords and self.keywords:
            self.refresh_keyword_index()

    def refresh_keyword_index(self) -> None:
        self.all_keywords = tuple(
            dict.fromkeys(kw for kr in self.keywords for kw in kr.keywords if kw)
        )


@dataclass
class _Findings:
    """扫描累积：命中标题集合、最佳档位、代表性证据。"""

    titles: set[str] = field(default_factory=set)
    best_tier: str = _TIER_REVIEW
    sample_source: str = "dex"
    sample_location: str = ""
    sample_snippet: str = ""

    def record(self, title: str, tier: str, source: str, location: str, snippet: str) -> None:
        self.titles.add(title)
        if tier == _TIER_HIGH and self.best_tier != _TIER_HIGH:
            # 升 high 时换更有力的样本作证据。
            self.best_tier = _TIER_HIGH
            self.sample_source, self.sample_location, self.sample_snippet = source, location, snippet
        elif not self.sample_snippet:
            self.sample_source, self.sample_location, self.sample_snippet = source, location, snippet


_WARNING_FORMAT_RE = re.compile(
    r"</?(?:p|div|li|ul|ol|br|pre|code|span|em|strong|b|i)\s{0,4}/?>"
    r"|(?:[-*+•>]|[0-9]{1,3}[.)])(?=\s)", re.IGNORECASE,
)


def _is_warning_example(clause: str) -> bool:
    # Layout-only or bullet clauses do not close an existing warning block.
    # Strip at most eight simple prefixes; never scan arbitrary HTML or attributes.
    body = clause.lstrip()
    for _ in range(8):
        marker = _WARNING_FORMAT_RE.match(body)
        if marker is None:
            break
        body = body[marker.end():].lstrip()
    return not body or _WARNING_EXAMPLE_RE.match(body) is not None


def _positive_clauses(text: str) -> Iterator[str]:
    """Ignore cautionary language and its immediate illustrative block."""
    start = 0
    warning = False
    for boundary in _SENTENCE_END_RE.finditer(text):
        clause = text[start:boundary.start()]
        if _WARNING_RE.search(clause):
            warning = True
        elif clause.strip() and not (warning and _is_warning_example(clause)):
            warning = False
            yield clause
        start = boundary.end()
    tail = text[start:]
    if tail.strip() and not _WARNING_RE.search(tail) and not (warning and _is_warning_example(tail)):
        yield tail


class SmsForwardingAnalyzer(BaseAnalyzer):
    """识别短信 / 验证码转发服务，产出 category=SMS_FORWARDING 的调证线索。"""

    name: str = "sms_forwarding"
    meta_key_categories = {
        'dex_strings_truncated': 'coverage',
        'sms_forwarding_count': 'record',
        # 资源面覆盖缺口：让 count=0 能区分「确实没有」与「没扫全」。
        'sms_forwarding_list_failed': 'coverage',
        'sms_forwarding_read_failed': 'coverage',
        'sms_forwarding_oversize_skipped': 'coverage',
        'sms_forwarding_budget_exhausted': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    # 既扫 dex 方法引用（组合证据，Android 专属）也扫文本资源，故声明 apk。
    requires: list[str] = ["apk"]

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)

        rules = self._load_rules()
        if not rules.keywords and not rules.combos and rules.webhook_host_re is None:
            logger.info("[%s] 无可用短信转发识别规则，跳过", self.name)
            result.meta["sms_forwarding_count"] = 0
            return result

        findings = _Findings()

        # 1) DEX 字符串（代码内关键词 / 方法引用 / 转发配置）。
        _ok, dex_strings = collect_dex_strings(ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result)

        # FP 收敛：若样本仅含正规短信"发送" SDK 标识且无任何转发/接收信号，整体放弃。
        sender_only = self._is_sender_sdk_present(dex_strings, rules)

        for s in dex_strings:
            self._scan_text(s, "dex", "dex_strings", rules, findings)
        self._scan_dex_receive(dex_strings, rules, findings)

        # 2) 文本资源（H5 / JS / json / xml 里的转发配置、关键词）。
        resource_coverage = self._scan_resources(ctx, rules, findings)
        # 只写实际发生的覆盖缺口；缺失键即「没发生过这类缺口」（见 core/coverage.py 的约定）。
        # ★键名写成字面量而非 coverage_meta_key(self.name, ...) 动态拼：meta_scan 契约要求
        #   「声明的键」与「代码里静态可见的写入」双向对齐，动态拼键会让扫描器只看到 <dynamic>、
        #   等于绕过整套契约。字面量虽啰嗦，但护栏能核。
        for suffix, value in resource_coverage.items():
            if suffix == "list_failed":
                result.meta["sms_forwarding_list_failed"] = value
            elif suffix == "read_failed":
                result.meta["sms_forwarding_read_failed"] = value
            elif suffix == "oversize_skipped":
                result.meta["sms_forwarding_oversize_skipped"] = value
            elif suffix == "budget_exhausted":
                result.meta["sms_forwarding_budget_exhausted"] = value

        lead = self._build_lead(findings, rules, sender_only)
        if lead is not None:
            result.leads.append(lead)

        result.meta["sms_forwarding_count"] = len(result.leads)
        if result.leads:
            logger.info(
                "[%s] 识别短信/验证码转发线索：%s（档位=%s）",
                self.name,
                "、".join(sorted(findings.titles)),
                findings.best_tier,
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
        rules: _Rules,
        findings: _Findings,
    ) -> None:
        """扫一段文本：中文关键词 / 转发目标手机号 / forward webhook URL。绝不抛。"""
        try:
            all_keywords = rules.all_keywords
            if not all_keywords and rules.keywords:
                rules.refresh_keyword_index()
                all_keywords = rules.all_keywords
            if "://" not in text and not any(kw in text for kw in all_keywords):
                return
            for clause in _positive_clauses(text):
                for kw_rule in rules.keywords:
                    if any(kw and kw in clause for kw in kw_rule.keywords):
                        findings.record(
                            kw_rule.title, kw_rule.tier, source, location, truncate(clause, 160)
                        )
                if "://" in clause and (
                    rules.webhook_host_re is not None or rules.webhook_path_re is not None
                ):
                    self._scan_webhook(clause, source, location, rules, findings)
            # A free-standing phone number never upgrades a hit. A cross-text title and
            # an unrelated number do not determine the same receiver, even within one APK.
        except Exception:
            logger.exception("[%s] 扫描文本失败：%s", self.name, location)

    def _scan_webhook(
        self,
        text: str,
        source: str,
        location: str,
        rules: _Rules,
        findings: _Findings,
    ) -> None:
        """从文本里抽 URL → 命中 forward webhook 指纹（排除已知基础设施）则记强证据。"""
        for m in _URL_RE.finditer(text):
            url = strip_url_tail(m.group(0))
            host = host_from_url(url)
            if not host or host_is_private(host):
                continue
            path = self._path_of(url)
            host_hit = rules.webhook_host_re is not None and rules.webhook_host_re.search(host)
            path_hit = (
                rules.webhook_path_re is not None and bool(path) and rules.webhook_path_re.search(path)
            )
            if not host_hit and not path_hit:
                continue
            # webhook 目标 host 若为已知正规基础设施则跳过（非转发窃取落点）。
            advice, _reason = infra.classify_domain(host)
            if advice == infra.ADVICE_SKIP:
                continue
            findings.record(
                "短信转发 webhook（转发目标）",
                _TIER_HIGH,
                source,
                location,
                truncate(url, 160),
            )

    def _scan_dex_receive(
        self, dex_strings: list[str], rules: _Rules, findings: _Findings
    ) -> None:
        """The flattened DEX pool can show vocabulary, but not a class or dataflow."""
        if not rules.combos:
            return
        try:
            receive_tokens = {
                token for combo in rules.combos for token in combo.receive_tokens if token
            }
            if not receive_tokens:
                return
            token_tuple = tuple(receive_tokens)
            # present_tokens 为大小写敏感的词边界精确匹配，且 _positive_clauses 仅产出原文子串，
            # 因此不含任何 receive_token 原文子串的字符串必不命中，可安全前置过滤。
            candidates = (text for text in dex_strings if any(tok in text for tok in token_tuple))
            strings = (clause for text in candidates for clause in _positive_clauses(text))
            present = present_tokens(receive_tokens, strings)
            if present:
                findings.record(
                    "单独检测到短信接收（未见绑定的转发证据）",
                    _TIER_REVIEW,
                    "dex",
                    "dex_strings",
                    "短信接收词汇命中",
                )
        except Exception:
            logger.exception("[%s] 统计短信接收词汇失败", self.name)

    def _scan_resources(self, ctx: "AnalysisContext", rules: _Rules, findings: _Findings) -> dict[str, int]:
        """扫描 APK 内文本资源（H5/JS/json/xml）里的关键词 / 转发配置。绝不抛。"""
        return scan_text_resources(
            ctx,
            self.name,
            lambda text, path: self._scan_text(text, "resource", path, rules, findings),
            max_bytes=_MAX_RESOURCE_BYTES,
            max_total_bytes=_MAX_TOTAL_RESOURCE_BYTES,
        )

    def _is_sender_sdk_present(self, dex_strings: list[str], rules: _Rules) -> bool:
        """样本是否命中正规短信发送 SDK 标识（用于 FP 收敛的辅助标志）。"""
        if not rules.sender_whitelist:
            return False
        try:
            for marker in rules.sender_whitelist:
                if marker and any(marker in s for s in dex_strings):
                    return True
        except Exception:
            logger.exception("[%s] 检查短信发送 SDK 白名单失败", self.name)
        return False

    @staticmethod
    def _path_of(url: str) -> str:
        """取 URL 中 host 之后的 path（含起始 ``/``）；无 path → 空串。"""
        return url_path_of(url)

    # ------------------------------------------------------------------
    # 出线索
    # ------------------------------------------------------------------

    def _build_lead(
        self, findings: _Findings, rules: _Rules, sender_only: bool
    ) -> Lead | None:
        if not findings.titles:
            return None

        # FP 收敛：命中正规短信发送 SDK 且非强档即不出弱线索（区分业务发短信 vs 接收转发窃取）。
        if sender_only and findings.best_tier != _TIER_HIGH:
            logger.debug("[%s] 命中正规短信发送 SDK 且非强档，FP 收敛跳过", self.name)
            return None

        if findings.best_tier == _TIER_HIGH:
            confidence = Confidence.HIGH
            advice = infra.ADVICE_INVESTIGATE
        else:
            confidence = Confidence.MEDIUM
            advice = infra.ADVICE_REVIEW

        ev = Evidence(
            source=findings.sample_source,
            location=findings.sample_location,
            snippet=findings.sample_snippet,
        )
        return Lead(
            category=LeadCategory.SMS_FORWARDING,
            value="短信 / 验证码转发服务",
            subject=None,
            where_to_request=rules.where_to_request,
            evidence_to_obtain=list(rules.evidence_to_obtain),
            confidence=confidence,
            source_refs=[ev],
            notes="转发特征：" + "、".join(sorted(findings.titles)),
            advice=advice,
        )

    # ------------------------------------------------------------------
    # 规则加载
    # ------------------------------------------------------------------

    def _load_rules(self) -> _Rules:
        data = load_rules(_RULES_NAME)
        if not isinstance(data, dict):
            if data:
                logger.warning("[%s] 规则顶层应为 dict，实际 %s", self.name, type(data).__name__)
            return _Rules()

        return _Rules(
            keywords=self._parse_keywords(data.get("keyword_patterns")),
            combos=self._parse_combos(data.get("combo_patterns")),
            evidence_to_obtain=as_str_list(data.get("evidence_to_obtain")),
            where_to_request=str_or_empty(data.get("where_to_request")) or _DEFAULT_WHERE,
            sender_whitelist=as_str_list(data.get("sender_sdk_whitelist")),
            webhook_host_re=self._compile(data.get("webhook_host_regex"), "webhook_host_regex"),
            webhook_path_re=self._compile(data.get("webhook_path_regex"), "webhook_path_regex"),
        )

    def _parse_keywords(self, raw: object) -> list[_KeywordRule]:
        if not isinstance(raw, list):
            if raw is not None:
                logger.warning("[%s] keyword_patterns 应为 list，实际 %s", self.name, type(raw).__name__)
            return []
        out: list[_KeywordRule] = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("id")
            if not isinstance(pid, str) or not pid.strip():
                logger.warning("[%s] 跳过缺 id 的 keyword 规则：%r", self.name, entry)
                continue
            keywords = as_str_list(entry.get("keywords"))
            if not keywords:
                logger.warning("[%s] 跳过无 keywords 的规则：%s", self.name, pid)
                continue
            tier = _TIER_HIGH if str_or_empty(entry.get("tier")).lower() == _TIER_HIGH else _TIER_REVIEW
            out.append(
                _KeywordRule(
                    id=pid.strip(),
                    title=str_or_empty(entry.get("title")) or pid.strip(),
                    tier=tier,
                    keywords=keywords,
                )
            )
        return out

    def _parse_combos(self, raw: object) -> list[_ComboRule]:
        if not isinstance(raw, list):
            if raw is not None:
                logger.warning("[%s] combo_patterns 应为 list，实际 %s", self.name, type(raw).__name__)
            return []
        out: list[_ComboRule] = []
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("id")
            if not isinstance(pid, str) or not pid.strip():
                logger.warning("[%s] 跳过缺 id 的 combo 规则：%r", self.name, entry)
                continue
            receive = as_str_list(entry.get("receive_tokens"))
            forward = as_str_list(entry.get("forward_tokens"))
            if not receive or not forward:
                logger.warning(
                    "[%s] 跳过缺 receive_tokens/forward_tokens 的 combo 规则：%s", self.name, pid
                )
                continue
            out.append(
                _ComboRule(
                    id=pid.strip(),
                    title=str_or_empty(entry.get("title")) or pid.strip(),
                    receive_tokens=receive,
                    forward_tokens=forward,
                )
            )
        return out

    def _compile(self, pattern: object, field_name: str) -> re.Pattern[str] | None:
        return compile_rule_regex(pattern, self.name, field_name)
