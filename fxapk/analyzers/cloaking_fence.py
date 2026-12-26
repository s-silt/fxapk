"""Passive DEX string-pool indicators, not observations of a gating branch."""

from __future__ import annotations

from itertools import islice
from typing import TYPE_CHECKING

from fxapk.analyzers._common import DEX_TRUNCATED_META_KEY
from fxapk.core.appframework import FENCE_CONDITIONS, FENCE_SOURCE_CLASSES, STATIC_DERIVED_BASIS
from fxapk.core.context import iter_dex_records
from fxapk.core.models import AnalyzerResult
from fxapk.core.registry import BaseAnalyzer, load_rules

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

_MAX_DEX_STRINGS = 1_250_000


def _condition_rules() -> dict[str, list[frozenset[str]]]:
    rules = load_rules("cloaking_fence")
    if not isinstance(rules, dict) or set(rules) != set(FENCE_CONDITIONS):
        raise ValueError("invalid cloaking_fence rule categories")
    groups: dict[str, list[frozenset[str]]] = {}
    for condition in FENCE_CONDITIONS:
        alternatives = rules[condition]
        if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= 16:
            raise ValueError("invalid cloaking_fence alternatives")
        groups[condition] = []
        for tokens in alternatives:
            if (
                not isinstance(tokens, list) or not 1 <= len(tokens) <= 4
                or not all(isinstance(token, str) and 1 <= len(token) <= 128 for token in tokens)
            ):
                raise ValueError("invalid cloaking_fence group")
            groups[condition].append(frozenset(tokens))
    return groups


class CloakingFenceAnalyzer(BaseAnalyzer):
    name = "cloaking_fence"
    requires = ["apk"]
    meta_key_categories = {"cloaking_fence": "record", DEX_TRUNCATED_META_KEY: "coverage"}
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: AnalysisContext) -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        rules = _condition_rules()
        expected = {token for groups in rules.values() for group in groups for token in group}
        seen: dict[tuple[str, str, str], set[str]] = {}
        truncated = False
        for index, record in enumerate(islice(iter_dex_records(ctx), _MAX_DEX_STRINGS + 1)):
            if index == _MAX_DEX_STRINGS:
                truncated = True
                break
            value = record.value
            if len(value) > 128 or value not in expected:
                continue
            origin = record.provenance
            if origin.get("kind") == "dex_static_deobf":
                continue
            kind, resolution = origin.get("source_kind"), origin.get("member_resolution")
            path, digest = origin.get("member_path"), origin.get("member_sha256")
            if (
                not isinstance(path, str) or not path or not isinstance(digest, str)
                or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest)
            ):
                continue
            if (
                kind == "main" and resolution == "name-lookup"
                and origin.get("sample_sha256")
                and origin["sample_sha256"] == getattr(ctx, "sample_sha256", None)
            ):
                source = "packaged_dex"
            elif kind == "extra" and resolution == "external-file":
                source = "supplied_dex"
            else:
                continue
            seen.setdefault((source, path, digest), set()).add(value)
        decode = getattr(ctx, "dex_decode_report", {})
        if isinstance(decode, dict):
            for row in decode.get("members", []):
                truncated |= any(reason in (
                    "record_count_budget", "record_char_budget", "total_char_budget",
                ) for reason in row.get("reason_codes", []))
        matched: dict[str, set[str]] = {source: set() for source in FENCE_SOURCE_CLASSES}
        for (source, _, _), tokens in seen.items():
            matched[source].update(
                key for key, groups in rules.items() if any(group <= tokens for group in groups)
            )
        indicators = {
            source: [key for key in FENCE_CONDITIONS if key in matched[source]]
            for source in FENCE_SOURCE_CLASSES if matched[source]
        }
        if truncated:
            result.meta[DEX_TRUNCATED_META_KEY] = True
        if indicators or truncated:
            result.meta["cloaking_fence"] = {
                "basis": STATIC_DERIVED_BASIS,
                "indicators_by_source": indicators,
                "scan_capped": truncated,
            }
        return result
