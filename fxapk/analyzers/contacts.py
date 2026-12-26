"""联系方式分析器 — QQ / 微信 / Telegram / 邮箱 → CONTACT 调证线索。

职责（见设计文档 §4 contacts 行）：
- 从 ctx.dex_strings() + 文本资源 + manifest_xml 用正则抽取联系方式。
- 规则来自 fxapk/rules/contacts.yaml（每类含 patterns / blacklist / 归属 / 可调取证据）。
- 每个**去重后的联系方式值** → Lead(category=CONTACT, value=联系方式, subject=平台,
  where_to_request, evidence_to_obtain, confidence, source_refs=Evidence)。
- meta["contacts"] 记录按类型计数，供报告/调试。

误报控制：QQ/微信要求上下文关键字（写在正则里）；
邮箱黑名单排除 @drawable/@string 等资源引用。

约束：
- 只依赖 AnalysisContext 公开接口，禁止 import androguard。
- 单点解析异常 try/except + logging，不让单条规则/单个数据源炸掉整个 analyze；不静默 pass。
- 全程 type hints。
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fxapk.core.redact import safe_exception_diagnostic
from fxapk.analyzers._common import (
    TEXT_RESOURCE_PREFIXES as _TEXT_PREFIXES,
)
from fxapk.analyzers._common import (
    TEXT_RESOURCE_SUFFIXES as _TEXT_SUFFIXES,
)
from fxapk.analyzers._common import (
    as_str_list as _as_str_list,
)
from fxapk.analyzers._common import (
    collect_dex_strings as _collect_dex_strings_shared,
)
from fxapk.analyzers._common import (
    collect_file_paths as _collect_file_paths_shared,
)
from fxapk.analyzers._common import (
    collect_text_resource_corpus as _collect_text_resource_corpus_shared,
)
from fxapk.analyzers._common import (
    is_text_resource as _is_text_resource_shared,
)
from fxapk.analyzers._common import (
    nonempty_str as _nonempty_str,
)
from fxapk.analyzers._common import (
    parse_confidence as _parse_confidence,
)
from fxapk.analyzers._common import (
    snippet_around as _snippet_around_shared,
)
from fxapk.analyzers._common import (
    str_or_empty as _str_or_empty,
)
from fxapk.analyzers._common import (
    truncate as _truncate_shared,
)
from fxapk.core.models import (
    ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    ANALYSIS_MODE_PASSIVE,
    AnalyzerResult,
    Confidence,
    Evidence,
    Lead,
    LeadCategory,
)
from fxapk.core.registry import BaseAnalyzer, load_rules

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_sre_parse: Any = None
try:
    import re._parser as _sre_parse  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover — Python < 3.11 / future stdlib fallback
    try:
        import sre_parse as _sre_parse  # type: ignore[no-redef]
    except ImportError:  # pragma: no cover
        _sre_parse = None

_RULES_NAME = "contacts"

_DEFAULT_EVIDENCE_TO_OBTAIN: tuple[str, ...] = (
    "账号实名注册信息",
    "绑定手机号 / 邮箱",
    "登录 IP 与设备信息",
)

_MAX_DEX_STRINGS = 1_000_000
_MAX_RESOURCE_FILES = 2_000
_MAX_RESOURCE_BYTES = 512 * 1024
# 每个类型最多产出的联系方式 Lead 数（防止极端样本刷屏）。
_MAX_LEADS_PER_TYPE = 200
_MAX_EVIDENCES = 5
_SNIPPET_MAX = 160

# IM 回传通道 kind 标识（CHANNEL 类）。
_KIND_TELEGRAM_BOT = "telegram_bot"
_KIND_WEBHOOK = "im_webhook"

# Telegram getMe 在线验证超时（秒）与响应体上限；仅在授权主动富化阶段使用。
_GETME_TIMEOUT = 8
_GETME_MAX_BYTES = 64 * 1024
_TELEGRAM_API_HOST = "api.telegram.org"  # leak-scan: allow Telegram Bot API 官方固定域名，非样本目标


@dataclass
class _ContactType:
    name: str
    kind: str
    subject: str = ""
    where_to_request: str = ""
    confidence: Confidence = Confidence.MEDIUM
    patterns: list[re.Pattern] = field(default_factory=list)
    blacklist: list[str] = field(default_factory=list)
    evidence_to_obtain: list[str] = field(default_factory=list)
    note: str = ""
    # Lead 分类：联系方式默认 CONTACT；IM 回传通道（telegram_bot/im_webhook）声明 channel
    # → 走 CHANNEL（value 用裸 token/webhook，不带类型前缀）。
    category: LeadCategory = LeadCategory.CONTACT
    compiled_patterns: list[tuple[re.Pattern[str], int, tuple[str, ...]]] = field(
        default_factory=list, repr=False
    )

    def __post_init__(self) -> None:
        if not self.compiled_patterns and self.patterns:
            self.compiled_patterns = [
                (rx, *_extract_required_literals(rx.pattern, rx.flags))
                for rx in self.patterns
            ]


@dataclass
class _ContactHit:
    value: str
    evidences: list[Evidence] = field(default_factory=list)
    # 弱置信：命中"疑似 vanity/占位"启发式但未在显式 denylist 中——保留但降为 LOW（C3 评审）。
    low_confidence: bool = False
    low_confidence_note: str = ""


class ContactsAnalyzer(BaseAnalyzer):
    """提取 QQ/微信/Telegram/邮箱，产出 CONTACT 调证线索。"""

    name: str = "contacts"
    meta_key_categories = {
        'contacts': 'signal',
        'dex_strings_truncated': 'coverage',
        'telegram_bot_tokens': 'signal',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []  # 纯静态，永远可用

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)

        types, default_evidence = self._load_rules()
        if not types:
            logger.info("[%s] 无可用联系方式规则，跳过识别", self.name)
            result.meta["contacts"] = {}
            return result

        corpus = self._build_corpus(ctx, result)
        counts: dict[str, int] = {}
        telegram_bot_tokens: list[str] = []

        for ctype in types:
            try:
                hits = self._match_type(ctype, corpus)
            except Exception:
                logger.exception("[%s] 联系方式类型匹配失败，跳过：%s", self.name, ctype.name)
                continue
            if not hits:
                continue
            counts[ctype.kind] = len(hits)
            for hit in hits:
                if ctype.kind == _KIND_TELEGRAM_BOT:
                    telegram_bot_tokens.append(hit.value)
                result.leads.append(self._lead(ctype, hit, default_evidence, ctx))

        result.meta["contacts"] = counts
        # IM 回传通道：Telegram bot token 列表写 meta，供后续团伙聚类（接料人归并）。
        result.meta["telegram_bot_tokens"] = telegram_bot_tokens
        total = sum(counts.values())
        if total:
            logger.info("[%s] 提取到 %d 条联系方式线索：%s", self.name, total, counts)
        else:
            logger.info("[%s] 未提取到联系方式线索", self.name)
        return result

    # ------------------------------------------------------------------
    # 语料
    # ------------------------------------------------------------------

    def _build_corpus(
        self, ctx: "AnalysisContext", result: AnalyzerResult | None = None
    ) -> list[tuple[str, str, str]]:
        """[(source, location, text)]：dex 字符串 + manifest + 文本资源。

        ★``result`` 用来把"扫描被截断"带回去：本分析器提取的是联系方式，截断意味着
        "未提取到联系方式线索"可能只是没扫到那一段——而那两件事对办案完全不同。
        """
        corpus: list[tuple[str, str, str]] = []

        # dex 字符串（location 置空，命中产 Evidence 时按需截断）
        _ok, dex_strings = _collect_dex_strings_shared(
            ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result
        )
        corpus.extend(("dex", "", s) for s in dex_strings)

        # manifest
        try:
            mf = ctx.manifest_xml
            if isinstance(mf, str) and mf:
                corpus.append(("manifest", "AndroidManifest.xml", mf))
        except Exception:
            logger.exception("[%s] 读取 manifest_xml 失败", self.name)

        # 文本资源
        files = _collect_file_paths_shared(ctx, self.name)
        corpus.extend(
            _collect_text_resource_corpus_shared(
                ctx,
                self.name,
                files,
                max_files=_MAX_RESOURCE_FILES,
                max_bytes=_MAX_RESOURCE_BYTES,
                is_text=self._is_text_resource,
            )
        )
        return corpus

    @staticmethod
    def _is_text_resource(path: str) -> bool:
        return _is_text_resource_shared(
            path, suffixes=_TEXT_SUFFIXES, prefixes=_TEXT_PREFIXES
        )

    # ------------------------------------------------------------------
    # 匹配
    # ------------------------------------------------------------------

    def _match_type(
        self, ctype: _ContactType, corpus: list[tuple[str, str, str]]
    ) -> list[_ContactHit]:
        """对一个类型扫全语料，按线索值去重聚合证据。"""
        by_value: dict[str, _ContactHit] = {}
        compiled = ctype.compiled_patterns
        if len(compiled) != len(ctype.patterns):
            compiled = [
                (rx, *_extract_required_literals(rx.pattern, rx.flags))
                for rx in ctype.patterns
            ]
        for rx, min_len, req_lits in compiled:
            for source, location, text in corpus:
                if min_len and len(text) < min_len:
                    continue
                if req_lits and not all(req in text for req in req_lits):
                    continue
                for m in rx.finditer(text):
                    value = _match_value(m)
                    if not value:
                        continue
                    if _is_blacklisted(value, ctype.blacklist) or _is_blacklisted(
                        m.group(0), ctype.blacklist
                    ):
                        continue
                    if not _valid_for_kind(ctype.kind, value):
                        continue
                    low_conf = False
                    low_conf_note = ""
                    hit = by_value.get(value)
                    if hit is None:
                        if len(by_value) >= _MAX_LEADS_PER_TYPE:
                            logger.warning(
                                "[%s] 类型 %s 命中超过上限 %d，截断",
                                self.name,
                                ctype.kind,
                                _MAX_LEADS_PER_TYPE,
                            )
                            return list(by_value.values())
                        hit = _ContactHit(
                            value=value,
                            low_confidence=low_conf,
                            low_confidence_note=low_conf_note,
                        )
                        by_value[value] = hit
                    if len(hit.evidences) < _MAX_EVIDENCES:
                        loc = _truncate(text) if source == "dex" and not location else location
                        hit.evidences.append(
                            Evidence(
                                source=source,
                                location=loc,
                                snippet=_snippet_around(text, m),
                            )
                        )
        return list(by_value.values())

    def _lead(
        self,
        ctype: _ContactType,
        hit: _ContactHit,
        default_evidence: list[str],
        ctx: "AnalysisContext",
    ) -> Lead:
        if ctype.category is LeadCategory.CHANNEL:
            return self._channel_lead(ctype, hit, default_evidence, ctx)

        evidence_to_obtain = (
            list(ctype.evidence_to_obtain) if ctype.evidence_to_obtain else list(default_evidence)
        )
        note = f"类型：{ctype.name}。" + (ctype.note or "")
        confidence = ctype.confidence
        if hit.low_confidence:
            confidence = Confidence.LOW
            if hit.low_confidence_note:
                note = f"{note} {hit.low_confidence_note}"
        return Lead(
            category=LeadCategory.CONTACT,
            value=f"{ctype.name}：{hit.value}",
            subject=ctype.subject or None,
            where_to_request=ctype.where_to_request or None,
            evidence_to_obtain=evidence_to_obtain,
            confidence=confidence,
            source_refs=list(hit.evidences),
            notes=note.strip(),
        )

    def _channel_lead(
        self,
        ctype: _ContactType,
        hit: _ContactHit,
        default_evidence: list[str],
        ctx: "AnalysisContext",
    ) -> Lead:
        """IM 回传通道 → CHANNEL Lead。

        与 CONTACT 的差异：
        - value 用**裸 token/webhook**（不带"类型："前缀），供后续团伙聚类直接比对。
        - webhook 按命中 URL 域名重新归属厂商主体（钉钉→阿里 / 企微→腾讯 / 飞书→字节），
          覆盖规则里的通用 subject。
        - Telegram bot token：默认离线**不**发 getMe（见 _maybe_getme 告警），notes 标未验证；
          仅在 online 能力下才尝试在线验证并把 bot username 写进 notes。
        """
        evidence_to_obtain = (
            list(ctype.evidence_to_obtain) if ctype.evidence_to_obtain else list(default_evidence)
        )
        subject = ctype.subject or None
        note = f"类型：{ctype.name}。" + (ctype.note or "")

        if ctype.kind == _KIND_WEBHOOK:
            vendor = _webhook_vendor(hit.value)
            if vendor:
                subject = vendor
        elif ctype.kind == _KIND_TELEGRAM_BOT:
            note = f"{note} {self._static_getme_note(ctx)}"

        return Lead(
            category=LeadCategory.CHANNEL,
            value=hit.value,
            subject=subject,
            where_to_request=ctype.where_to_request or None,
            evidence_to_obtain=evidence_to_obtain,
            confidence=ctype.confidence,
            source_refs=list(hit.evidences),
            notes=note.strip(),
        )

    @staticmethod
    def _static_getme_note(ctx: "AnalysisContext") -> str:
        """静态分析阶段绝不发起网络请求，仅记录未验证/待授权主动富化提示。"""
        if not _ctx_online(ctx):
            return (
                "未验证：默认离线未发 getMe（主动请求 api.telegram.org 会在对方侧留下"
                "可观测痕迹、可能致 token 被撤换）；如需在线核验请显式启用 online 能力。"
            )
        if _ctx_mode(ctx) != ANALYSIS_MODE_AUTHORIZED_ACTIVE:
            return (
                "未验证：passive 模式未发 getMe（用接料人 token 主动触其 live bot 会在对方侧留下可观测痕迹）；"
                "如确需在线核验请显式 --mode authorized-active。"
            )
        return _AUTHORIZED_ACTIVE_PENDING_NOTE

    def _maybe_getme(self, token: str, ctx: "AnalysisContext") -> str:
        """Telegram bot token 在线核验（仅限授权主动富化阶段调用，默认 OFF）。"""
        if not _ctx_online(ctx):
            return self._static_getme_note(ctx)
        if _ctx_mode(ctx) != ANALYSIS_MODE_AUTHORIZED_ACTIVE:
            return self._static_getme_note(ctx)
        username = self._getme_username(token)
        if username:
            return f"getMe 在线验证通过：bot @{username}。"
        return "getMe 在线验证失败（token 可能已失效 / 无网）；保留静态 token 线索待人工核实。"

    def _getme_username(self, token: str) -> str | None:
        """经 ``pinned_transport`` 钉定会话调 Telegram Bot API ``getMe``。

        仅在授权主动富化阶段调用：禁用环境代理（``trust_env=False``）、禁止重定向、流式限体。
        全异常捕获并记录脱敏日志（绝不打印 token）。
        """
        import json as _json

        if not isinstance(token, str) or not _is_valid_bot_token(token):
            return None
        url = f"https://{_TELEGRAM_API_HOST}/bot{token}/getMe"
        session: Any = None
        resp: Any = None
        try:
            from fxapk.config.fetch import _build_guarded_session, _checked_addresses
            from fxapk.enrichers._http import _cap_body

            candidates, why = _checked_addresses(url)
            if not candidates:
                logger.warning("[%s] Telegram getMe 目标地址被拒绝：%s", self.name, why)
                return None
            session = _build_guarded_session(
                pinned_hosts={_TELEGRAM_API_HOST: tuple(str(ip) for ip in candidates)}
            )
            if session is None:
                logger.warning("[%s] Telegram getMe 钉定传输守卫不可用，跳过", self.name)
                return None
            resp = session.get(url, timeout=_GETME_TIMEOUT, stream=True, allow_redirects=False)
            if getattr(resp, "status_code", 0) != 200:
                return None
            capped = _cap_body(resp, _GETME_MAX_BYTES)
            payload = _json.loads(capped.content.decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001 — getMe 失败不得炸主流程
            logger.warning(
                "[%s] Telegram getMe 失败（保留静态线索）：%s",
                self.name,
                safe_exception_diagnostic(exc),
            )
            return None
        finally:
            if resp is not None:
                try:
                    resp.close()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("[%s] 关闭 getMe 响应失败：%s", self.name, type(exc).__name__)
            if session is not None:
                try:
                    session.close()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("[%s] 关闭 getMe 会话失败：%s", self.name, type(exc).__name__)
        if not isinstance(payload, dict) or not payload.get("ok"):
            return None
        result = payload.get("result")
        if isinstance(result, dict):
            username = result.get("username")
            if isinstance(username, str) and username:
                return username
        return None

    # ------------------------------------------------------------------
    # 规则加载
    # ------------------------------------------------------------------

    def _load_rules(self) -> tuple[list[_ContactType], list[str]]:
        data = load_rules(_RULES_NAME)
        default_evidence = list(_DEFAULT_EVIDENCE_TO_OBTAIN)

        if not isinstance(data, dict):
            logger.warning(
                "[%s] 规则顶层应为 dict，实际 %s；无规则可用", self.name, type(data).__name__
            )
            return [], default_evidence

        meta = data.get("meta")
        if isinstance(meta, dict):
            ev = _as_str_list(meta.get("evidence_to_obtain"))
            if ev:
                default_evidence = ev

        raw_types = data.get("types")
        if not isinstance(raw_types, list):
            logger.warning("[%s] types 字段应为 list，实际 %s", self.name, type(raw_types).__name__)
            return [], default_evidence

        types: list[_ContactType] = []
        for entry in raw_types:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            kind = entry.get("kind")
            if not _nonempty_str(name) or not _nonempty_str(kind):
                logger.warning("[%s] 跳过缺少 name/kind 的联系方式规则：%r", self.name, entry)
                continue
            patterns = self._compile_patterns(_as_str_list(entry.get("patterns")), name)
            if not patterns:
                logger.warning("[%s] 跳过无有效正则的联系方式规则：%s", self.name, name)
                continue
            types.append(
                _ContactType(
                    name=name.strip(),
                    kind=kind.strip(),
                    subject=_str_or_empty(entry.get("subject")),
                    where_to_request=_str_or_empty(entry.get("where_to_request")),
                    confidence=_parse_confidence(entry.get("confidence")) or Confidence.MEDIUM,
                    patterns=patterns,
                    blacklist=[b.lower() for b in _as_str_list(entry.get("blacklist"))],
                    evidence_to_obtain=_as_str_list(entry.get("evidence_to_obtain")),
                    note=_str_or_empty(entry.get("note")),
                    category=_parse_category(entry.get("category")),
                )
            )
        return types, default_evidence

    def _compile_patterns(self, patterns: list[str], type_name: str) -> list[re.Pattern]:
        compiled: list[re.Pattern] = []
        for pat in patterns:
            try:
                compiled.append(re.compile(pat, re.IGNORECASE))
            except re.error:
                logger.warning("[%s] 类型 %s 的正则非法，跳过：%r", self.name, type_name, pat)
        return compiled


# ---------------------------------------------------------------------------
# 模块级工具
# ---------------------------------------------------------------------------


def _extract_required_literals(
    pattern: str, flags: int = re.IGNORECASE
) -> tuple[int, tuple[str, ...]]:
    """从正则 AST 无条件顶层序列提取必选最小长度与大小写无关 ASCII 字面量。

    仅遍历顶层顺序节点及无条件 SUBPATTERN；遇到 BRANCH、min==0 重复、断言或任意
    未知节点均截断缓冲并跳过，保证零假阴性（100% 保命中集合不变）。异常回退 ``(0, ())``。
    """
    if not pattern or _sre_parse is None:
        return 0, ()
    try:
        parsed = _sre_parse.parse(pattern, flags)
        min_width = int(parsed.getwidth()[0])
        op_literal = _sre_parse.LITERAL
        op_subpattern = _sre_parse.SUBPATTERN
        repeat_ops = tuple(
            op
            for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
            if (op := getattr(_sre_parse, name, None)) is not None
        )
        literals: list[str] = []
        buf: list[str] = []

        def _flush() -> None:
            if buf:
                literals.append("".join(buf))
                buf.clear()

        def _walk(nodes: Any) -> None:
            for op, av in nodes:
                if op == op_literal:
                    if isinstance(av, int) and 0 < av < 128:
                        ch = chr(av)
                        if ch.lower() == ch.upper():
                            buf.append(ch)
                            continue
                    _flush()
                elif op == op_subpattern:
                    _walk(av[3])
                elif op in repeat_ops:
                    _flush()
                    if av[0] >= 1:
                        _walk(av[2])
                        _flush()
                else:
                    _flush()

        _walk(parsed)
        _flush()
        deduped = list(dict.fromkeys(literals))
        required = tuple(
            sorted(
                (
                    lit
                    for lit in deduped
                    if not any(lit != other and lit in other for other in deduped)
                ),
                key=len,
                reverse=True,
            )
        )
        return max(0, min_width), required
    except Exception:
        return 0, ()


def _match_value(m: re.Match) -> str:
    """取线索值：有捕获组用首个非空组，否则用整段匹配。"""
    if m.groups():
        for g in m.groups():
            if g:
                return g.strip()
    return m.group(0).strip()


def _is_blacklisted(text: str, blacklist: list[str]) -> bool:
    if not blacklist:
        return False
    low = text.lower()
    return any(b in low for b in blacklist)


def _parse_category(value: object) -> LeadCategory:
    """规则 category 字段 → LeadCategory；缺省 / 未知 → CONTACT（联系方式默认）。

    目前只识别 "channel"（IM 回传通道）；其余一律按联系方式 CONTACT 处理，保证旧规则零影响。
    """
    if isinstance(value, str) and value.strip().lower() == "channel":
        return LeadCategory.CHANNEL
    return LeadCategory.CONTACT


# Telegram bot token 形态闸：冒号前 8-10 位纯数字，冒号后正好 35 位 base64url。
# 用独立 fullmatch 二次校验（不依赖松正则），剔除被误命中的长冒号分隔串。
_BOT_TOKEN_RE = re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35}")


def _is_valid_bot_token(value: str) -> bool:
    """严格校验 Telegram bot token 形态：冒号前 8-10 位纯数字、冒号后正好 35 位 [A-Za-z0-9_-]。"""
    return bool(_BOT_TOKEN_RE.fullmatch(value))


# IM webhook 域名 → 厂商主体（接收方平台主体）。按域名子串归属。
_WEBHOOK_VENDORS: tuple[tuple[str, str], ...] = (
    ("oapi.dingtalk.com", "钉钉群机器人（阿里巴巴 / 钉钉，接料通道）"),
    ("qyapi.weixin.qq.com", "企业微信群机器人（腾讯，接料通道）"),
    ("open.feishu.cn", "飞书群机器人（字节跳动 / 飞书，接料通道）"),
)


def _webhook_vendor(url: str) -> str | None:
    """按 webhook URL 域名归属接收方厂商主体；未知域名返回 None（保留规则通用 subject）。"""
    low = url.lower()
    for domain, vendor in _WEBHOOK_VENDORS:
        if domain in low:
            return vendor
    return None


_AUTHORIZED_ACTIVE_PENDING_NOTE = (
    "未验证：静态分析阶段不发起网络请求；待授权主动富化阶段（经 pinned_transport）执行 Telegram getMe 核验。"
)
_MAX_GETME_VERIFY = 8


def enrich_telegram_bot_leads(leads: list[Lead], config: Any) -> int:
    """授权主动富化入口：仅在 ``online=True`` 且 ``authorized-active`` 下执行 getMe 核验。"""
    if not bool(getattr(config, "online", False)):
        return 0
    if bool(getattr(config, "enrichment_dry_run", False)):
        return 0
    if getattr(config, "mode", ANALYSIS_MODE_PASSIVE) != ANALYSIS_MODE_AUTHORIZED_ACTIVE:
        return 0
    from types import SimpleNamespace

    analyzer = ContactsAnalyzer()
    ctx_proxy: Any = SimpleNamespace(config=config)
    updated = 0
    for lead in leads:
        if lead.category != LeadCategory.CHANNEL or "Telegram" not in (lead.subject or ""):
            continue
        if not isinstance(lead.value, str) or not _is_valid_bot_token(lead.value):
            continue
        existing = lead.notes or ""
        if "getMe 在线验证" in existing:
            continue
        cleaned = existing.replace(_AUTHORIZED_ACTIVE_PENDING_NOTE, "").strip()
        if updated >= _MAX_GETME_VERIFY:
            overflow_note = (
                f"未验证：超出单轮 Telegram getMe 核验上限（{_MAX_GETME_VERIFY}），保留静态 token 线索待人工核实。"
            )
            lead.notes = f"{cleaned} {overflow_note}".strip()
            continue
        verdict = analyzer._maybe_getme(lead.value, ctx_proxy)
        lead.notes = f"{cleaned} {verdict}".strip()
        updated += 1
    return updated


def _ctx_online(ctx: "AnalysisContext") -> bool:
    """analyzer 是否具备 online 能力（用于门控 getMe 在线验证）。

    读 ctx.config.online（与 pipeline 的 online 能力门控一致）；读不到一律视为离线（保守）。
    """
    try:
        return bool(getattr(ctx.config, "online", False))
    except Exception:
        logger.debug("[contacts] 读取 ctx.config.online 失败，按离线处理", exc_info=True)
        return False


def _ctx_mode(ctx: "AnalysisContext") -> str:
    """analyzer 的网络模式（用于门控 getMe 这种**主动**探测）。

    读 ctx.config.mode；读不到一律按 passive（保守：不发主动探测）。与 pipeline._mode_gate 同口径。
    """
    try:
        return getattr(ctx.config, "mode", ANALYSIS_MODE_PASSIVE) or ANALYSIS_MODE_PASSIVE
    except Exception:
        logger.debug("[contacts] 读取 ctx.config.mode 失败，按 passive 处理", exc_info=True)
        return ANALYSIS_MODE_PASSIVE


# 邮箱后缀白名单：邮箱必须以真实 TLD 结尾，否则多为代码误报
# （如 Kotlin `this@AbstractTypeConstructor.builtIns` / `x@y.type` / `@a.parameters`）。
_EMAIL_TLDS: frozenset[str] = frozenset(
    {
        "com", "cn", "net", "org", "gov", "edu", "io", "co", "me", "info",
        "biz", "vip", "top", "xyz", "club", "shop", "site", "cc", "tv",
        "hk", "tw", "mo", "jp", "kr", "sg", "us", "uk", "ru", "de", "fr",
        "qq", "163", "126", "gmail", "outlook", "hotmail", "foxmail",
        "mobi", "pro", "live", "icloud", "yeah", "sina", "sohu", "aliyun",
    }
)


def _valid_for_kind(kind: str, value: str) -> bool:
    """按类型做额外有效性校验，剔除代码误报。

    email：取 @ 后域名的末段（TLD），必须是真实 TLD（小写、在白名单）。
           这能杀掉 Kotlin `this@Class.prop` / `x@y.type` 这类被邮箱正则误命中的代码。
    telegram_bot：形态闸——冒号前 8-10 位纯数字、冒号后正好 35 位 [A-Za-z0-9_-]，
                  剔除被松正则误命中的长冒号分隔串。
    其它类型：不额外限制。
    """
    if kind == _KIND_TELEGRAM_BOT:
        return _is_valid_bot_token(value)
    if kind != "email":
        return True
    at = value.rfind("@")
    if at < 0:
        return False
    domain = value[at + 1:]
    if "." not in domain:
        return False
    tld = domain.rsplit(".", 1)[-1]
    return tld.isalpha() and tld.lower() in _EMAIL_TLDS


# ---------------------------------------------------------------------------
# 手机号提取已于 2026-07-24 整类移除（详见 rules/contacts.yaml 的说明注释）。
# 原 _classify_phone / _longest_repeat_run / 占位号 denylist / vanity-run 启发式
# 一并删除：规则里没有 kind=phone 后它们永不被调用，留着是死代码。
# 实证依据：语料库样本提取的「手机号」经逐条回原文核验，全部为误报
#（矢量图坐标 / Lottie 数值 / π / SHA 常量 / 合约字节码 / 货币配置）。
# ★短信转发分析器（sms_forwarding.py）的手机号提取是**上下文门控**的
#  （须与转发关键词共现才记证据），属真线索，不受本次移除影响。
# ---------------------------------------------------------------------------


def _snippet_around(text: str, m: re.Match, radius: int = 40) -> str:
    """联系方式命中片段：复用共享实现，半径默认 40（与原行为一致）。"""
    return _snippet_around_shared(text, m, radius)


def _truncate(text: str, limit: int = _SNIPPET_MAX) -> str:
    return _truncate_shared(text, limit)
