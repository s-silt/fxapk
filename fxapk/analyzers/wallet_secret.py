"""wallet_secret 分析器：从 dex / 资源里挖**钱包私钥 / 助记词**（直接掌控资金的最高价值物证）。

与 payment 的链上地址互补：地址是「钱往哪去」，私钥 / 助记词是「直接能动钱」——掌握即可
转移 / 冻结资金、派生全部地址上链回溯。检测全部走**校验和**（BIP-39 / Base58Check），
误报近零（见 core/walletsecret）。EVM 裸私钥（0x+64hex）与哈希同形，**须近邻上下文关键词
门控**才采信，避免把普通哈希误判私钥。

约束（与其它分析器一致）：只用 AnalysisContext 公开接口、规则/词表数据化、资源扫描带上限、
never-throw try/except + logging、全 type hints、宁缺毋滥。
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from fxapk.analyzers._common import (
    collect_dex_strings,
    scan_text_resources,
    truncate,
)
from fxapk.core import walletsecret
from fxapk.core._public_wallet_vectors import is_public_test_vector
from fxapk.core.models import AnalyzerResult, Confidence, Evidence, Finding, Lead, LeadCategory, Severity
from fxapk.core.registry import BaseAnalyzer

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_MAX_DEX_STRINGS = 200_000
_MAX_RESOURCE_BYTES = 4_000_000
_MAX_TOTAL_RESOURCE_BYTES = 64_000_000
# EVM 裸私钥上下文门控：候选前后此窗口内须出现钱包凭据关键词才采信。
_CTX_WINDOW = 80
_CTX_KEYWORDS = (
    "私钥", "助记词", "钱包", "密钥", "种子",
    "privatekey", "private_key", "privkey", "mnemonic", "seed",
    "secret", "keystore", "wallet", "walletconnect",
)

_WHERE = "无直接调证对象（链上追踪 / 资金控制用）"
_EVIDENCE = (
    "据该凭据派生的全部钱包地址（多链）",
    "链上资金流向与归集点（TronScan / Etherscan 等）",
    "对接交易所 / Tether 冻结与调取 KYC",
)
_KIND_LABEL = {
    "mnemonic": "助记词（BIP-39 钱包恢复短语）",
    "wif": "WIF 比特币私钥",
    "evm_privkey": "EVM 裸私钥",
}


class WalletSecretAnalyzer(BaseAnalyzer):
    """检测钱包私钥 / 助记词，产出 category=WALLET_SECRET 的高敏调证线索。"""

    name: str = "wallet_secret"
    meta_key_categories = {
        'dex_strings_truncated': 'coverage',
        'wallet_secret_count': 'record',
        # 资源面覆盖缺口：让 count=0 能区分「确实没有」与「没扫全」。
        'wallet_secret_list_failed': 'coverage',
        'wallet_secret_read_failed': 'coverage',
        'wallet_secret_oversize_skipped': 'coverage',
        'wallet_secret_budget_exhausted': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        # value -> (kind, source, location)
        hits: dict[str, tuple[str, str, str]] = {}

        _ok, dex_strings = collect_dex_strings(ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result)
        needs_public_vector_review = False
        for s in dex_strings:
            if self._scan_text(s, "dex", "dex_strings", hits):
                needs_public_vector_review = True
        resource_coverage, resource_review = self._scan_resources(ctx, hits)
        if needs_public_vector_review or resource_review:
            result.findings.append(Finding(
                id="wallet_public_vector_passphrase_label_review",
                title="公开测试词与独立口令字段共现，待核",
                severity=Severity.INFO,
                category="wallet_secret",
                description="同一文本单元内的公开测试词近邻有口令字段名。未读取字段值、未判定是否设置或有效。",
                recommendation="人工核查字段用途与部署配置；不要在报告中记录字段内容。",
                confidence=Confidence.LOW,
            ))
        # 只写实际发生的覆盖缺口；缺失键即「没发生过这类缺口」（见 core/coverage.py 的约定）。
        # ★键名写成字面量而非 coverage_meta_key(self.name, ...) 动态拼：meta_scan 契约要求
        #   「声明的键」与「代码里静态可见的写入」双向对齐，动态拼键会让扫描器只看到 <dynamic>、
        #   等于绕过整套契约。字面量虽啰嗦，但护栏能核。
        for suffix, value in resource_coverage.items():
            if suffix == "list_failed":
                result.meta["wallet_secret_list_failed"] = value
            elif suffix == "read_failed":
                result.meta["wallet_secret_read_failed"] = value
            elif suffix == "oversize_skipped":
                result.meta["wallet_secret_oversize_skipped"] = value
            elif suffix == "budget_exhausted":
                result.meta["wallet_secret_budget_exhausted"] = value

        for value, (kind, source, location) in sorted(hits.items()):
            if is_public_test_vector(kind, value):
                continue  # Public conformance fixtures are not sample-specific findings.
            try:
                result.leads.append(self._build_lead(value, kind, source, location))
            except Exception:
                logger.exception("[%s] 构建线索失败（已跳过）：%s", self.name, kind)

        result.meta["wallet_secret_count"] = len(result.leads)
        if result.leads:
            kinds = sorted({hits[lead.value][0] for lead in result.leads})
            logger.info("[%s] 命中钱包凭据 %d 条（%s）", self.name, len(result.leads), "、".join(kinds))
        return result

    def _scan_text(
        self, text: str, source: str, location: str, hits: dict[str, tuple[str, str, str]]
    ) -> bool:
        """保留既有观察，另返回不含值与原文的公开测试词口令字段待核标志。"""
        if not text:
            return False
        review = False
        try:
            mnemonics, review = walletsecret.scan_mnemonics_for_analyzer(text, is_public_test_vector)
            for sec in mnemonics:
                hits.setdefault(sec.value, ("mnemonic", source, location))
            for sec in walletsecret.find_wif_keys(text):
                hits.setdefault(sec.value, ("wif", source, location))
            lowered = text.lower()
            for value, start, end in walletsecret.find_evm_privkey_candidates(text):
                lo = max(0, start - _CTX_WINDOW)
                hi = min(len(text), end + _CTX_WINDOW)
                window = lowered[lo:hi]
                if any(kw in window for kw in _CTX_KEYWORDS):
                    hits.setdefault(value, ("evm_privkey", source, location))
        except Exception:
            logger.exception("[%s] 扫描文本失败：%s", self.name, location)
        return review

    def _scan_resources(
        self, ctx: "AnalysisContext", hits: dict[str, tuple[str, str, str]],
    ) -> tuple[dict[str, int], bool]:
        """沿既有有界资源读取累积观察与脱敏待核标志。"""
        review = False

        def scan(text: str, path: str) -> None:
            nonlocal review
            if self._scan_text(text, "resource", path, hits):
                review = True

        coverage = scan_text_resources(
            ctx, self.name, scan,
            max_bytes=_MAX_RESOURCE_BYTES,
            max_total_bytes=_MAX_TOTAL_RESOURCE_BYTES,
        )
        return coverage, review

    def _build_lead(self, value: str, kind: str, source: str, location: str) -> Lead:
        # 校验和 / 上下文门控通过 → 近乎确定，HIGH·建议调证。
        ev = Evidence(source=source, location=location, snippet=truncate(value, 120))
        return Lead(
            category=LeadCategory.WALLET_SECRET,
            value=value,
            subject=None,
            where_to_request=_WHERE,
            evidence_to_obtain=list(_EVIDENCE),
            confidence=Confidence.HIGH,
            source_refs=[ev],
            notes=f"高敏：{_KIND_LABEL.get(kind, kind)}，掌握即可转移 / 冻结资金并上链回溯派生地址",
            advice="建议调证",
        )
