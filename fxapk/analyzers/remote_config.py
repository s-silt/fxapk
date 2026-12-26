"""远程配置对象、死信箱（MITRE T1481.001）与 DoH/DNS-TXT 二级配置引导分析器。

离线、零网络静态扫描多路来源（DEX 字符串、APK 文本/JSON/XML/JS/HTML 资源、有界 native ``.so``
字符串，以及 ``WebContext`` 文件与 HAR 正文），识别：
1. 对象存储与公开托管死信箱 URL → ``LeadCategory.REMOTE_CONFIG``（境内可控对象存储/Gitee 直出
   ``advice="建议调证"`` 与法定受文主体；境外死信箱保留完整原始 URL 供授权档拉取解码）；
2. 非公开 DoH 模板（``/dns-query``）、DoH TXT 引导 URL（``?name=<domain>&type=TXT|16``）与
   DEX/JS 的 DNS-TXT 查询调用（``InitialDirContext`` + ``TXT`` / ``TYPE_TXT`` / ``resolveTxt``）
   → ``Finding(id="DEAD-DROP-DOH-TXT-BOOTSTRAP", severity=Severity.HIGH)``、自定义解析端/查询域名
   的 ``Endpoint``（绝不直接产 DOMAIN/IP Lead，统一交由 pipeline 建链）以及完整 DoH TXT 引导 URL 的
   ``LeadCategory.REMOTE_CONFIG``。
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs

from fxapk.analyzers._common import (
    BINARY_RESOURCE_SUFFIXES,
    TEXT_RESOURCE_PREFIXES,
    ios_extensionless_text,
    TEXT_RESOURCE_SUFFIXES,
    EndpointCollector,
    app_so_paths,
    is_text_resource,
    iter_bounded_so_bytes,
    truncate,
)
from fxapk.analyzers.dns_bypass import _RESOLVER_MARKERS as _PUBLIC_DOH_DOMAINS
from fxapk.config.discover import DiscoveryRules, classify_config_url, parse_http_url_safe
from fxapk.config.models import RemoteConfigCandidate
from fxapk.core import infra
from fxapk.core.context import iter_dex_records
from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    ADVICE_REVIEW,
    AnalyzerResult,
    Confidence,
    Evidence,
    Finding,
    Lead,
    LeadCategory,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.textutil import (
    host_is_private,
    strip_url_tail as _strip_url_tail,
    valid_url_host,
)
from fxapk.network.fingerprints import is_public_dns_resolver

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

# 仅 http/https 的对象 URL 可下载（ws/mqtt 等通道由 endpoints 覆盖，此处不收）。
_URL_RE = re.compile(r"""https?://[^\s"'`<>()\[\]{}\\^|,;]+""", re.IGNORECASE)
_NATIVE_ASCII_RE = re.compile(rb"[\x20-\x7e]{10,}")
_NATIVE_PREFILTER_TOKENS: tuple[bytes, ...] = (
    b"://",
    b"dns-query",
    b"TYPE_TXT",
    b"resolveTxt",
    b"InitialDirContext",
)

# 扫描预算上限（有界执行，防大包/加固样本拖垮）。
_MAX_DEX_STRINGS = 1_000_000
_MAX_RESOURCE_FILES = 500
_MAX_RESOURCE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_RESOURCE_BYTES = 16 * 1024 * 1024
_MAX_SO_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_SO_BYTES = 64 * 1024 * 1024
_MAX_DOH_EVIDENCE = 8
_MAX_CANDIDATES = 256
_MAX_DOH_ITEMS = 256
_MAX_DOH_QNAMES_PER_URL = 16

_EXTRA_TEXT_SUFFIXES: tuple[str, ...] = (
    *TEXT_RESOURCE_SUFFIXES,
    ".yaml",
    ".yml",
    ".ts",
    ".vue",
    ".wxml",
)

# DNS-TXT 引导 API 检测模式（DEX / JS / 资源）。
_TYPE_TXT_RE = re.compile(r"\bTYPE_TXT\b")
_RESOLVE_TXT_RE = re.compile(r"\bresolveTxt\b")
_TXT_OWNER_LABEL_PAT = r"(?:_[A-Za-z0-9](?:[A-Za-z0-9_-]{0,60}[A-Za-z0-9])?|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
_RESOLVE_TXT_DOMAIN_RE = re.compile(
    rf"""\bresolveTxt\s*\(\s*['"]({_TXT_OWNER_LABEL_PAT}(?:\.{_TXT_OWNER_LABEL_PAT})+)['"]""",
)
_DIR_CTX_TXT_DOMAIN_RE = re.compile(
    rf"""(?:getAttributes\s*\(\s*['"]|dns:///)({_TXT_OWNER_LABEL_PAT}(?:\.{_TXT_OWNER_LABEL_PAT})+)\.?(?![A-Za-z0-9_.-])""",
)
_TXT_LITERAL_RE = re.compile(r"""['"]TXT['"]""")
_DNS_QNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DNS_TXT_OWNER_LABEL_RE = re.compile(r"^(?:_[a-z0-9](?:[a-z0-9_-]{0,60}[a-z0-9])?|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$")
_DOH_QUERY_PATH_RE = re.compile(r"/dns-query(?:/|$)")
_DOH_RESOLVE_PATH_RE = re.compile(r"/resolve(?:/|$)")
_DNS_API_CTX_RE = re.compile(
    r"(?i)(?:DnsResolver|android[./]net[./]Dns|javax[./]naming[./]directory|"
    r"org[./]xbill[./]DNS|minidns|dnsjava|DnsClient|DnsQuery|DnsRecord|"
    r"dns[._-]?query|resolveTxt|InitialDirContext|rawQuery|dns:///)"
)
_DNS_API_WIN = 256
_CAP_READ_REASONS = frozenset({"actual_over_cap", "declared_over_cap", "decompression_budget", "missing_declaration"})

_PUBLIC_DOH_SUFFIXES: tuple[str, ...] = tuple(
    dict.fromkeys(
        item
        for host in _PUBLIC_DOH_DOMAINS
        for item in (host, ".".join(host.split(".")[-2:]) if host.count(".") >= 2 else host)
    )
)

# 境内死信箱 / 对象存储法定受文主体（不含 _NON_RECIPIENT_MARKERS，直出协查文书）。
_DOMESTIC_DEAD_DROP_RECIPIENTS: dict[str, str] = {
    "gitee-raw": "深圳市奥思维网络科技有限公司（Gitee 码云）",
    "aliyun-oss": "阿里云计算有限公司",
    "tencent-cos": "腾讯云计算（北京）有限责任公司",
    "huawei-obs": "华为云计算技术有限公司",
    "qiniu": "上海七牛信息技术有限公司（七牛云）",
    "upyun": "杭州又拍云科技有限公司（又拍云）",
    "baidu-bos": "北京百度网讯科技有限公司（百度智能云）",
    "ctyun-zos": "天翼云科技有限公司",
    "volcengine-tos": "北京火山引擎科技有限公司",
    "kingsoft-ks3": "北京金山云网络技术有限公司",
}

_OVERSEAS_DEAD_DROP_RECIPIENTS: dict[str, str] = {
    "github-raw": "GitHub, Inc.",
    "github-gist": "GitHub, Inc.",
    "telegraph": "Telegraph (Telegram)",
    "pastebin-raw": "Pastebin",
    "aws-s3": "Amazon Web Services, Inc.",
    "cloudflare-r2": "Cloudflare, Inc.",
}

_DOMESTIC_DEAD_DROP_EVIDENCE: tuple[str, ...] = (
    "上传者/Bucket 所属账号的实名认证（KYC）主体信息及注册时间",
    "账号绑定手机号、邮箱与支付结算信息",
    "涉案对象的上传记录、变更历史及操作来源 IP",
    "涉案时段该对象的下载与访问 IP 日志",
)

_EVIDENCE_TO_OBTAIN: tuple[str, ...] = (
    "向对象存储/CDN 厂商调取该 bucket/对象的上传主体实名、访问日志与对象历史版本",
)

_OVERSEAS_DEAD_DROP_EVIDENCE: tuple[str, ...] = (
    "在授权档抓取并多层解码该死信箱原始载荷，提取二级业务域名/IP 并固定原始内容哈希",
    "必要时依法经跨境司法协助渠道调取上传账号元数据与操作日志",
)

_DOH_TXT_EVIDENCE: tuple[str, ...] = (
    "在授权档拉取该 DoH TXT 引导地址并解码响应载荷，提取动态下发的二级域名/IP",
    "核查所查询 TXT 域名注册商、权威 DNS 解析变更历史及对应账号信息",
)


def _is_public_doh_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if is_public_dns_resolver(h):
        return True
    if any(h == marker or h.endswith("." + marker) for marker in _PUBLIC_DOH_SUFFIXES):
        return True
    return infra.is_known_infra(h)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _normalize_query_domain(raw: str, *, allow_underscore_prefix: bool = False) -> str | None:
    if not isinstance(raw, str) or not raw:
        return None
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw):
        return None
    if any(ch in raw for ch in ("/", "@", ":", "?", "#", "\\")):
        return None
    cleaned = raw.rstrip(".").lower()
    if not cleaned or cleaned == "localhost" or len(cleaned) > 253:
        return None
    labels = cleaned.split(".")
    label_re = _DNS_TXT_OWNER_LABEL_RE if allow_underscore_prefix else _DNS_QNAME_LABEL_RE
    if (
        len(labels) < 2
        or not all(label_re.fullmatch(lbl) for lbl in labels[:-1])
        or not _DNS_QNAME_LABEL_RE.fullmatch(labels[-1])
    ):
        return None
    if labels[-1].isdigit() or _is_ip_literal(cleaned):
        return None
    return cleaned


@dataclass
class _CandidateHit:
    candidate: RemoteConfigCandidate
    evidence_source: str
    provenance: dict[str, Any] | None = None
    locator: dict[str, Any] | None = None


@dataclass
class _ScanCoverage:
    read_failed: int = 0
    budget_exhausted: bool = False
    items_truncated: int = 0


@dataclass
class _DohBootstrapState:
    custom_doh_urls: set[str]
    doh_txt_urls: dict[str, tuple[str, str]]  # url -> (ev_source, location)
    txt_domains: set[str]
    api_signals: set[str]
    evidences: list[Evidence]
    _ev_seen: set[tuple[str, str, str]]

    @classmethod
    def empty(cls) -> "_DohBootstrapState":
        return cls(
            custom_doh_urls=set(),
            doh_txt_urls={},
            txt_domains=set(),
            api_signals=set(),
            evidences=[],
            _ev_seen=set(),
        )

    def add_evidence(self, source: str, location: str, snippet: str) -> None:
        key = (source, location, snippet)
        if key in self._ev_seen or len(self.evidences) >= _MAX_DOH_EVIDENCE:
            return
        self._ev_seen.add(key)
        self.evidences.append(Evidence(source=source, location=location, snippet=truncate(snippet, 200)))

    @property
    def triggered(self) -> bool:
        return bool(self.custom_doh_urls or self.doh_txt_urls or self.api_signals)


class RemoteConfigAnalyzer(BaseAnalyzer):
    """发现远程配置、死信箱（T1481.001）与 DoH/DNS-TXT 二级配置引导线索（被动）。"""

    name = "remote_config"
    requires: list[str] = []
    meta_key_categories = {
        "dex_strings_truncated": "coverage",
        "remote_config_candidate_count": "record",
        "remote_config_dex_candidate_count": "coverage",
        "remote_config_source_scope": "coverage",
        "remote_config_read_failed": "coverage",
        "remote_config_budget_exhausted": "coverage",
        "remote_config_items_truncated": "coverage",
    }
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        rules = DiscoveryRules.load()
        candidates: dict[str, _CandidateHit] = {}
        collector = EndpointCollector()
        doh_state = _DohBootstrapState.empty()
        cov = _ScanCoverage()
        scopes: list[str] = []

        platform = str(getattr(ctx, "platform", "android") or "android").strip().lower()
        if platform == "web":
            self._scan_web(ctx, result, rules, candidates, collector, doh_state, scopes, cov)
        else:
            dex_failed_only = self._scan_android(
                ctx, result, rules, candidates, collector, doh_state, scopes, cov
            )
            if dex_failed_only:
                result.error = "dex 字符串扫描失败"
                return result

        leads: list[Lead] = [self._to_lead(hit) for hit in candidates.values()]
        seen_lead_urls = {lead.value for lead in leads}
        for doh_url, (ev_source, location) in doh_state.doh_txt_urls.items():
            if doh_url in seen_lead_urls:
                continue
            seen_lead_urls.add(doh_url)
            leads.append(self._to_doh_txt_lead(doh_url, ev_source, location))

        result.leads = leads
        result.endpoints = collector.endpoints({"url": 0, "domain": 1, "ip": 2})
        if doh_state.triggered:
            result.findings.append(self._build_doh_finding(doh_state))

        dex_count = sum(1 for lead in leads if any(ev.source == "dex" for ev in lead.source_refs))
        result.meta["remote_config_candidate_count"] = len(leads)
        result.meta["remote_config_dex_candidate_count"] = dex_count
        result.meta["remote_config_source_scope"] = "+".join(scopes) if scopes else "none"
        if cov.read_failed:
            result.meta["remote_config_read_failed"] = cov.read_failed
        if cov.budget_exhausted:
            result.meta["remote_config_budget_exhausted"] = True
        if cov.items_truncated:
            result.meta["remote_config_items_truncated"] = cov.items_truncated
        return result

    # ------------------------------------------------------------------
    # 多源扫描：Android（DEX + 文本资源 + 有界 native .so）与 Web（文件 + HAR）
    # ------------------------------------------------------------------

    def _scan_android(
        self,
        ctx: "AnalysisContext",
        result: AnalyzerResult,
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        scopes: list[str],
        cov: _ScanCoverage,
    ) -> bool:
        has_dex = callable(getattr(ctx, "dex_string_records", None)) or callable(
            getattr(ctx, "dex_strings", None)
        )
        has_files = callable(getattr(ctx, "list_files", None)) and callable(
            getattr(ctx, "read_file", None)
        )
        has_native = callable(getattr(ctx, "native_libs", None)) or has_files

        if has_dex:
            dex_ok = self._scan_dex_corpus(ctx, result, rules, candidates, collector, doh_state, cov)
            if dex_ok:
                plat = str(getattr(ctx, "platform", "android") or "android").strip().lower()
                scopes.append("dex-strings" if plat == "android" else "binary-strings")
            else:
                cov.read_failed += 1
                if not has_files and not has_native:
                    return True

        if has_files:
            scanned_res = self._scan_text_assets(
                ctx, rules, candidates, collector, doh_state, cov, source="resource"
            )
            if scanned_res:
                scopes.append("resources")

        if has_native and callable(getattr(ctx, "read_file", None)):
            scanned_so = self._scan_native(ctx, rules, candidates, collector, doh_state, cov)
            if scanned_so:
                scopes.append("native")

        return False

    def _scan_web(
        self,
        ctx: "AnalysisContext",
        result: AnalyzerResult,
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        scopes: list[str],
        cov: _ScanCoverage,
    ) -> None:
        if callable(getattr(ctx, "list_files", None)) and callable(getattr(ctx, "read_file", None)):
            if self._scan_text_assets(
                ctx, rules, candidates, collector, doh_state, cov, source="web", web_mode=True
            ):
                scopes.append("web-files")

        try:
            from fxapk.analyzers.web_har import decode_har_evidence

            har_result, bodies = decode_har_evidence(ctx)
        except Exception:
            logger.exception("[%s] 解析 WebContext HAR 正文失败", self.name)
            cov.read_failed += 1
            return

        cov.read_failed += (
            int(har_result.meta.get("web_har_read_failed", 0) or 0)
            + int(bool(har_result.meta.get("web_har_list_failed")))
            + int(bool(har_result.error))
        )
        if (
            har_result.meta.get("web_har_content_truncated")
            or har_result.meta.get("web_har_files_truncated")
            or har_result.meta.get("web_har_items_truncated")
        ):
            cov.budget_exhausted = True

        if not bodies:
            return
        scopes.append("har")
        total_bytes = 0
        for body in bodies:
            if total_bytes >= _MAX_TOTAL_RESOURCE_BYTES:
                logger.warning("[%s] HAR 正文扫描达总字节上限，停止", self.name)
                cov.budget_exhausted = True
                break
            if len(body.data) > _MAX_RESOURCE_BYTES or body.body_truncated:
                cov.budget_exhausted = True
            raw = body.data[:_MAX_RESOURCE_BYTES]
            total_bytes += len(raw)
            result.evidence_inputs[body.location] = body.provenance()
            text = raw.decode("utf-8", errors="replace")
            self._scan_text_block(
                text,
                ev_source="web",
                location=body.location,
                rules=rules,
                candidates=candidates,
                collector=collector,
                doh_state=doh_state,
                cov=cov,
            )

    def _scan_dex_corpus(
        self,
        ctx: "AnalysisContext",
        result: AnalyzerResult,
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
    ) -> bool:
        initial_dir_loc: tuple[str, str, str] | None = None
        txt_literal_seen = False
        dns_uri_domains: dict[str, tuple[str, str, str]] = {}
        dns_uri_dropped: set[str] = set()
        dns_uri_dropped_count = 0

        from fxapk.analyzers._common import (
            is_single_structured_url_candidate,
            is_valid_network_url,
            record_evidence_source,
        )

        plat = str(getattr(ctx, "platform", "android") or "android").strip().lower()
        try:
            for idx, record in enumerate(iter_dex_records(ctx)):
                if isinstance(record.provenance, dict) and record.provenance.get("is_profile_payload") is True:
                    continue
                if idx >= _MAX_DEX_STRINGS:
                    logger.warning("[%s] DEX 字符串超过上限 %d，截断扫描", self.name, _MAX_DEX_STRINGS)
                    result.meta["dex_strings_truncated"] = True
                    break
                s = record.value
                if not s:
                    continue
                ev_source, loc = record_evidence_source(
                    record, default_location=f"dex-string[{idx}]", fallback_platform=plat,
                )
                if "://" in s:
                    if (
                        isinstance(record.provenance, dict)
                        and record.provenance.get("source") in {"plist", "macho", "pe", "dotnet", "pyinstaller"}
                        and is_single_structured_url_candidate(s)
                    ):
                        s_strip = s.strip()
                        if is_valid_network_url(s_strip):
                            self._record_single_url(
                                s_strip,
                                ev_source=ev_source,
                                location=loc,
                                rules=rules,
                                candidates=candidates,
                                collector=collector,
                                doh_state=doh_state,
                                cov=cov,
                                provenance=record.provenance or None,
                                locator=record.locator or None,
                            )
                    else:
                        self._scan_urls_in_text(
                            s,
                            ev_source=ev_source,
                            location=loc,
                            rules=rules,
                            candidates=candidates,
                            collector=collector,
                            doh_state=doh_state,
                            cov=cov,
                            provenance=record.provenance or None,
                            locator=record.locator or None,
                        )
                if "InitialDirContext" in s and initial_dir_loc is None:
                    initial_dir_loc = (ev_source, loc, s)
                if s.strip() == "TXT" or _TXT_LITERAL_RE.search(s):
                    txt_literal_seen = True
                if "dns:///" in s:
                    for m in _DIR_CTX_TXT_DOMAIN_RE.finditer(s):
                        if not m.group(0).startswith("dns:///"):
                            continue
                        qname = _normalize_query_domain(m.group(1), allow_underscore_prefix=True)
                        if not qname or _is_public_doh_host(qname) or qname in dns_uri_domains:
                            continue
                        if len(dns_uri_domains) >= _MAX_DOH_ITEMS:
                            if qname not in dns_uri_dropped:
                                if len(dns_uri_dropped) < _MAX_DOH_ITEMS * 4:
                                    dns_uri_dropped.add(qname)
                                dns_uri_dropped_count += 1
                            continue
                        dns_uri_domains[qname] = (ev_source, loc, m.group(0))
                self._scan_dns_txt_api_in_text(
                    s,
                    ev_source=ev_source,
                    location=loc,
                    collector=collector,
                    doh_state=doh_state,
                    cov=cov,
                    check_dir_ctx_pair=False,
                )
        except Exception:
            logger.exception("[%s] 遍历 dex_strings 失败", self.name)
            return False

        if initial_dir_loc is not None and txt_literal_seen:
            init_src, loc, snippet = initial_dir_loc
            doh_state.api_signals.add("InitialDirContext+TXT")
            doh_state.add_evidence(init_src, loc, f"{snippet} [TXT]")
            for qname, (dns_src, dns_loc, snippet) in dns_uri_domains.items():
                self._record_txt_domain(
                    qname,
                    ev_source=dns_src,
                    location=dns_loc,
                    snippet=snippet,
                    collector=collector,
                    doh_state=doh_state,
                    cov=cov,
                )
            if dns_uri_dropped_count:
                cov.items_truncated += dns_uri_dropped_count
        return True

    def _scan_text_assets(
        self,
        ctx: "AnalysisContext",
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
        *,
        source: str,
        web_mode: bool = False,
    ) -> bool:
        try:
            paths = sorted(p for p in ctx.list_files() if isinstance(p, str))
        except Exception:
            logger.exception("[%s] 枚举资源文件失败", self.name)
            cov.read_failed += 1
            return False

        scanned_count = 0
        examined_any = False
        total_bytes = 0
        bounded_fn = getattr(ctx, "read_file_bounded", None)
        decl_fn = getattr(ctx, "original_declared_size", None)
        if not callable(decl_fn):
            decl_fn = getattr(ctx, "declared_size", None)
        from fxapk.analyzers._common import HBC_MAGICS, ios_bundle_member_sets, ios_incomplete_plist_members

        ios_hermes, ios_parsed_plists = ios_bundle_member_sets(ctx)
        ios_incomplete_plists = ios_incomplete_plist_members(ctx)
        is_ios_platform = str(getattr(ctx, "platform", "android") or "android").strip().lower() == "ios"
        for path in paths:
            if path in ios_hermes or path in ios_parsed_plists:
                continue
            if path in ios_incomplete_plists:
                cov.read_failed += 1
                continue
            low = path.replace("\\", "/").lower()
            if low.endswith(BINARY_RESOURCE_SUFFIXES) or low.endswith((".har", ".har.json", ".mobileconfig", ".mobileprovision")):
                continue
            if web_mode:
                if not low.endswith(_EXTRA_TEXT_SUFFIXES):
                    continue
            elif not (is_ios_platform and low.endswith(".jsbundle")) and not ios_extensionless_text(ctx, path) and not is_text_resource(
                low, suffixes=_EXTRA_TEXT_SUFFIXES, prefixes=TEXT_RESOURCE_PREFIXES
            ):
                continue

            if scanned_count >= _MAX_RESOURCE_FILES or total_bytes >= _MAX_TOTAL_RESOURCE_BYTES:
                logger.warning("[%s] 文本资源扫描达上限，剩余文件跳过", self.name)
                cov.budget_exhausted = True
                break

            cap = min(_MAX_RESOURCE_BYTES, _MAX_TOTAL_RESOURCE_BYTES - total_bytes)
            if cap <= 0:
                cov.budget_exhausted = True
                break

            if callable(decl_fn):
                try:
                    declared = decl_fn(path)
                except Exception as exc:
                    logger.debug("[%s] 查询资源声明大小失败：%s (%s)", self.name, path, type(exc).__name__)
                    declared = None
                if declared is not None:
                    if isinstance(declared, bool) or not isinstance(declared, int) or declared < 0:
                        cov.read_failed += 1
                        scanned_count += 1
                        continue
                    if declared > _MAX_RESOURCE_BYTES or total_bytes + declared > _MAX_TOTAL_RESOURCE_BYTES:
                        cov.budget_exhausted = True
                        scanned_count += 1
                        continue

            scanned_count += 1
            raw_bytes: bytes | None = None
            if callable(bounded_fn):
                try:
                    res = bounded_fn(path, cap)
                except Exception:
                    logger.exception("[%s] 有界读取文本资源失败：%s", self.name, path)
                    cov.read_failed += 1
                    total_bytes += cap
                    continue
                if isinstance(res, tuple) and len(res) == 2:
                    raw, reason = res
                    reason_s = str(reason or "").strip().lower()
                    if reason_s == "actual_over_cap":
                        cov.budget_exhausted = True
                        total_bytes += cap
                        continue
                    if not isinstance(raw, (bytes, bytearray)):
                        if reason_s in _CAP_READ_REASONS:
                            cov.budget_exhausted = True
                            if reason_s == "declared_over_cap":
                                total_bytes += cap
                        elif reason_s:
                            cov.read_failed += 1
                        continue
                    raw_bytes = bytes(raw)
                else:
                    cov.read_failed += 1
                    continue
            else:
                try:
                    raw = ctx.read_file(path)
                except Exception:
                    logger.exception("[%s] 读取文本资源失败：%s", self.name, path)
                    cov.read_failed += 1
                    continue
                if not isinstance(raw, (bytes, bytearray)):
                    continue
                raw_bytes = bytes(raw)

            if not raw_bytes or raw_bytes[:8] in HBC_MAGICS:
                continue
            if len(raw_bytes) > cap:
                cov.budget_exhausted = True
                total_bytes += len(raw_bytes)
                continue
            total_bytes += len(raw_bytes)
            if str(getattr(ctx, "platform", "") or "").strip().lower() == "windows":
                from fxapk.analyzers._common import decode_windows_text_strict

                decoded_win = decode_windows_text_strict(raw_bytes)
                if decoded_win is None:
                    cov.read_failed += 1
                    continue
                text = decoded_win
            else:
                text = raw_bytes.decode("utf-8", errors="replace")
            examined_any = True
            self._scan_text_block(
                text,
                ev_source=source,
                location=path,
                rules=rules,
                candidates=candidates,
                collector=collector,
                doh_state=doh_state,
                cov=cov,
            )
        return examined_any

    def _scan_native(
        self,
        ctx: "AnalysisContext",
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
    ) -> bool:
        so_paths = app_so_paths(ctx, self.name)
        if not so_paths:
            return False
        scanned = False
        so_stats: dict[str, int] = {}
        for path, data in iter_bounded_so_bytes(
            ctx,
            self.name,
            so_paths,
            max_bytes=_MAX_SO_BYTES,
            max_total_bytes=_MAX_TOTAL_SO_BYTES,
            stats=so_stats,
            budget_log_msg="[%s] native .so 累计读入达上限，剩余库未扫",
        ):
            scanned = True
            for match in _NATIVE_ASCII_RE.finditer(data):
                raw_run = match.group(0)
                if not any(tok in raw_run for tok in _NATIVE_PREFILTER_TOKENS):
                    continue
                ascii_run = raw_run.decode("ascii", errors="ignore")
                if not ascii_run:
                    continue
                self._scan_text_block(
                    ascii_run,
                    ev_source="native",
                    location=path,
                    rules=rules,
                    candidates=candidates,
                    collector=collector,
                    doh_state=doh_state,
                    cov=cov,
                )
        cov.read_failed += so_stats.get("read_failed", 0)
        if so_stats.get("oversize_skipped") or so_stats.get("budget_exhausted"):
            cov.budget_exhausted = True
        return scanned

    def _scan_text_block(
        self,
        text: str,
        *,
        ev_source: str,
        location: str,
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
    ) -> None:
        if "://" in text:
            self._scan_urls_in_text(
                text,
                ev_source=ev_source,
                location=location,
                rules=rules,
                candidates=candidates,
                collector=collector,
                doh_state=doh_state,
                cov=cov,
            )
        self._scan_dns_txt_api_in_text(
            text,
            ev_source=ev_source,
            location=location,
            collector=collector,
            doh_state=doh_state,
            cov=cov,
            check_dir_ctx_pair=True,
        )

    def _record_single_url(
        self,
        url: str,
        *,
        ev_source: str,
        location: str,
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
        provenance: dict[str, Any] | None = None,
        locator: dict[str, Any] | None = None,
    ) -> None:
        if url not in candidates:
            cand = classify_config_url(url, location, rules)
            if cand is not None:
                if len(candidates) >= _MAX_CANDIDATES:
                    cov.items_truncated += 1
                else:
                    candidates[url] = _CandidateHit(
                        candidate=cand,
                        evidence_source=ev_source,
                        provenance=dict(provenance) if provenance else None,
                        locator=dict(locator) if locator else None,
                    )
        self._inspect_doh_url(
            url,
            ev_source=ev_source,
            location=location,
            collector=collector,
            doh_state=doh_state,
            cov=cov,
        )

    def _scan_urls_in_text(
        self,
        text: str,
        *,
        ev_source: str,
        location: str,
        rules: DiscoveryRules,
        candidates: dict[str, _CandidateHit],
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
        provenance: dict[str, Any] | None = None,
        locator: dict[str, Any] | None = None,
    ) -> None:
        for match in _URL_RE.finditer(text):
            url = _strip_url_tail(match.group(0))
            if not url:
                continue
            self._record_single_url(
                url,
                ev_source=ev_source,
                location=location,
                rules=rules,
                candidates=candidates,
                collector=collector,
                doh_state=doh_state,
                cov=cov,
                provenance=provenance,
                locator=locator,
            )

    def _record_txt_domain(
        self,
        raw_domain: str,
        *,
        ev_source: str,
        location: str,
        snippet: str,
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
    ) -> None:
        qname = _normalize_query_domain(raw_domain, allow_underscore_prefix=True)
        if not qname or _is_public_doh_host(qname):
            return
        if qname not in doh_state.txt_domains:
            if len(doh_state.txt_domains) >= _MAX_DOH_ITEMS:
                cov.items_truncated += 1
                return
            doh_state.txt_domains.add(qname)
        ev = Evidence(source=ev_source, location=location, snippet=truncate(snippet, 200))
        collector.add(qname, "domain", ev, is_private=host_is_private(qname))

    def _inspect_doh_url(
        self,
        url: str,
        *,
        ev_source: str,
        location: str,
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
    ) -> None:
        safe = parse_http_url_safe(url)
        if safe is None:
            return
        parsed, host, _segments = safe
        if host == "localhost" or (not _is_ip_literal(host) and not valid_url_host(host)):
            return
        low_path = (parsed.path or "").lower()
        has_dns_query_path = _DOH_QUERY_PATH_RE.search(low_path) is not None
        is_doh_endpoint = has_dns_query_path or _DOH_RESOLVE_PATH_RE.search(low_path) is not None
        if not is_doh_endpoint:
            return

        qs = parse_qs(parsed.query, keep_blank_values=False)
        q_types = [v.strip().upper() for k, vs in qs.items() if k.lower() == "type" for v in vs]
        is_txt_query = any(v in ("TXT", "16") for v in q_types)
        q_names: list[str] = []
        seen_qnames: set[str] = set()
        qnames_dropped = 0
        for k, vs in qs.items():
            if k.lower() != "name":
                continue
            for v in vs:
                norm = _normalize_query_domain(v, allow_underscore_prefix=is_txt_query)
                if norm is None or norm in seen_qnames:
                    continue
                if len(q_names) >= _MAX_DOH_QNAMES_PER_URL:
                    qnames_dropped += 1
                    continue
                seen_qnames.add(norm)
                q_names.append(norm)

        is_custom_doh = has_dns_query_path and not _is_public_doh_host(host)
        is_doh_txt = is_txt_query and bool(q_names)
        if not (is_custom_doh or is_doh_txt):
            return

        ev = Evidence(source=ev_source, location=location, snippet=truncate(url, 200))
        if is_custom_doh:
            admitted = url in doh_state.custom_doh_urls
            if not admitted:
                if len(doh_state.custom_doh_urls) >= _MAX_DOH_ITEMS:
                    cov.items_truncated += 1
                else:
                    doh_state.custom_doh_urls.add(url)
                    admitted = True
            if admitted:
                doh_state.add_evidence(ev_source, location, url)
                is_clear = parsed.scheme.lower() == "http"
                is_ip = _is_ip_literal(host)
                is_priv = host_is_private(host)
                collector.add(url, "url", ev, is_cleartext=is_clear, is_private=is_priv)
                collector.add(host, "ip" if is_ip else "domain", ev, is_cleartext=is_clear, is_private=is_priv)

        if is_doh_txt:
            txt_admitted = url in doh_state.doh_txt_urls
            if not txt_admitted:
                if len(doh_state.doh_txt_urls) >= _MAX_DOH_ITEMS:
                    cov.items_truncated += 1
                else:
                    doh_state.doh_txt_urls[url] = (ev_source, location)
                    txt_admitted = True
            if txt_admitted:
                if qnames_dropped:
                    cov.items_truncated += qnames_dropped
                doh_state.add_evidence(ev_source, location, url)
                for qname in q_names:
                    self._record_txt_domain(
                        qname,
                        ev_source=ev_source,
                        location=location,
                        snippet=url,
                        collector=collector,
                        doh_state=doh_state,
                        cov=cov,
                    )

    def _scan_dns_txt_api_in_text(
        self,
        text: str,
        *,
        ev_source: str,
        location: str,
        collector: EndpointCollector,
        doh_state: _DohBootstrapState,
        cov: _ScanCoverage,
        check_dir_ctx_pair: bool,
    ) -> None:
        if "TYPE_TXT" in text:
            for m in _TYPE_TXT_RE.finditer(text):
                win = text[max(0, m.start() - _DNS_API_WIN) : min(len(text), m.end() + _DNS_API_WIN)]
                if _DNS_API_CTX_RE.search(win):
                    doh_state.api_signals.add("TYPE_TXT")
                    doh_state.add_evidence(ev_source, location, "TYPE_TXT")
                    break

        if _RESOLVE_TXT_RE.search(text):
            doh_state.api_signals.add("resolveTxt")
            doh_state.add_evidence(ev_source, location, "resolveTxt")
            for m in _RESOLVE_TXT_DOMAIN_RE.finditer(text):
                self._record_txt_domain(
                    m.group(1),
                    ev_source=ev_source,
                    location=location,
                    snippet=m.group(0),
                    collector=collector,
                    doh_state=doh_state,
                    cov=cov,
                )

        if check_dir_ctx_pair and "InitialDirContext" in text and _TXT_LITERAL_RE.search(text):
            doh_state.api_signals.add("InitialDirContext+TXT")
            doh_state.add_evidence(ev_source, location, 'InitialDirContext ["TXT"]')
            for m in _DIR_CTX_TXT_DOMAIN_RE.finditer(text):
                self._record_txt_domain(
                    m.group(1),
                    ev_source=ev_source,
                    location=location,
                    snippet=m.group(0),
                    collector=collector,
                    doh_state=doh_state,
                    cov=cov,
                )

    # ------------------------------------------------------------------
    # Lead / Finding 构造
    # ------------------------------------------------------------------

    def _to_lead(self, hit: _CandidateHit) -> Lead:
        cand = hit.candidate
        ev = Evidence(
            source=hit.evidence_source,
            location=cand.source_ref,
            snippet=cand.url[:200],
            provenance=dict(hit.provenance) if hit.provenance else {},
            locator=dict(hit.locator) if hit.locator else {},
        )

        domestic_recipient = _DOMESTIC_DEAD_DROP_RECIPIENTS.get(cand.store_kind)
        if domestic_recipient is not None and "dead-drop-url" in cand.reasons:
            notes = (
                f"境内对象存储/代码托管死信箱对象（{cand.store_kind}，MITRE T1481.001）；"
                f"命中：{', '.join(cand.reasons)}。可依法向受文主体调取上传者/Bucket 实名与访问日志，"
                "亦可在授权档拉取并多层解码动态域名/IP 池。"
            )
            return Lead(
                category=LeadCategory.REMOTE_CONFIG,
                value=cand.url,
                subject=domestic_recipient,
                where_to_request=domestic_recipient,
                evidence_to_obtain=list(_DOMESTIC_DEAD_DROP_EVIDENCE),
                confidence=Confidence.HIGH,
                source_refs=[ev],
                notes=notes,
                advice=ADVICE_INVESTIGATE,
            )

        overseas_recipient = _OVERSEAS_DEAD_DROP_RECIPIENTS.get(cand.store_kind)
        if overseas_recipient is not None and "dead-drop-url" in cand.reasons:
            notes = (
                f"境外公开托管/对象存储死信箱 URL（{cand.store_kind}，MITRE T1481.001）；"
                f"命中：{', '.join(cand.reasons)}。保留完整原始地址，授权档可下载并剥离 HTML/多层编码载荷。"
            )
            return Lead(
                category=LeadCategory.REMOTE_CONFIG,
                value=cand.url,
                where_to_request=overseas_recipient,
                evidence_to_obtain=list(_OVERSEAS_DEAD_DROP_EVIDENCE),
                confidence=Confidence.HIGH,
                source_refs=[ev],
                notes=notes,
                advice=ADVICE_REVIEW,
            )

        notes = (
            f"远程配置对象候选（{cand.store_kind}）；命中：{', '.join(cand.reasons)}。"
            "授权档可下载 + 多层解码，取其中的动态域名/IP 池。"
        )
        return Lead(
            category=LeadCategory.REMOTE_CONFIG,
            value=cand.url,
            where_to_request=cand.store_kind if cand.store_kind != "http" else None,
            evidence_to_obtain=list(_EVIDENCE_TO_OBTAIN),
            confidence=Confidence.MEDIUM,
            source_refs=[ev],
            notes=notes,
            advice=ADVICE_REVIEW,
        )

    def _to_doh_txt_lead(self, url: str, ev_source: str, location: str) -> Lead:
        return Lead(
            category=LeadCategory.REMOTE_CONFIG,
            value=url,
            where_to_request=None,
            evidence_to_obtain=list(_DOH_TXT_EVIDENCE),
            confidence=Confidence.HIGH,
            source_refs=[Evidence(source=ev_source, location=location, snippet=truncate(url, 200))],
            notes="DoH DNS-TXT 二级配置引导 URL（MITRE T1481.001 / T1071.004）；授权档可直接拉取并解码 TXT 载荷。",
            advice=ADVICE_REVIEW,
        )

    def _build_doh_finding(self, doh_state: _DohBootstrapState) -> Finding:
        summary_parts: list[str] = []
        if doh_state.custom_doh_urls:
            summary_parts.append(f"自定义 DoH 模板 {len(doh_state.custom_doh_urls)} 条")
        if doh_state.doh_txt_urls:
            summary_parts.append(f"DoH TXT 引导 URL {len(doh_state.doh_txt_urls)} 条")
        if doh_state.txt_domains:
            summary_parts.append("TXT 查询域名：" + "、".join(sorted(doh_state.txt_domains)[:4]))
        if doh_state.api_signals:
            summary_parts.append("DNS-TXT 查询调用：" + "、".join(sorted(doh_state.api_signals)))
        detail = "；".join(summary_parts)
        return Finding(
            id="DEAD-DROP-DOH-TXT-BOOTSTRAP",
            title="疑似 DoH / DNS-TXT 二级配置引导通道",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH if (doh_state.custom_doh_urls or doh_state.doh_txt_urls) else Confidence.MEDIUM,
            category="network",
            description=(
                f"样本静态检出通过自定义 DoH（/dns-query）或 DNS TXT 记录拉取动态二级配置的引导特征（{detail}）。"
                "区别于常规商用 HTTPDNS/公共 DoH 解析，该模式常用于隐藏真实控制端地址并动态轮换域名/IP 池。"
            ),
            recommendation=(
                "核查自定义 DoH 服务端及所查询 TXT 域名的注册商、权威解析与托管归属；"
                "在授权档使用 --online --mode authorized-active 拉取并解码对应配置载荷，固定二级端点证据。"
            ),
            evidences=list(doh_state.evidences),
            references=["MITRE ATT&CK T1481.001", "MITRE ATT&CK T1071.004"],
        )
