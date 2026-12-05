from fxapk.analyzers import cloaking_fence
from fxapk.analyzers._common import DEX_TRUNCATED_META_KEY
from fxapk.analyzers.cloaking_fence import CloakingFenceAnalyzer
from fxapk.core.observations import DexStringRecord
from fxapk.report.digest import build_digest
from tests.conftest import FakeContext


class SourceContext(FakeContext):
    sample_sha256 = "a" * 64

    def __init__(self, sources):
        super().__init__()
        self.sources = sources

    def dex_string_records(self):
        for kind, path, values in self.sources:
            for value in values:
                yield DexStringRecord(value, {
                    "sample_sha256": self.sample_sha256,
                    "source_kind": kind,
                    "member_path": path,
                    "member_sha256": "b" * 64,
                    "member_resolution": "name-lookup" if kind == "main" else "external-file",
                })


def test_passive_exact_indicators_only() -> None:
    result = CloakingFenceAnalyzer().analyze(SourceContext([("main", "classes.dex", [
        "Landroid/telephony/TelephonyManager;", "getSimCountryIso", "Ljava/util/Locale;",
        "getCountry", "vpn_required", "invite_required", "invite_required",
    ])]))
    assert result.meta["cloaking_fence"] == {
        "basis": "derived_static",
        "indicators_by_source": {"packaged_dex": ["sim", "locale", "vpn", "invite"]},
        "scan_capped": False,
    }
    assert not result.leads and not result.endpoints and not result.findings
    assert build_digest({"meta": result.meta})["static_detection"] == result.meta


def test_partial_tokens_are_not_conditions() -> None:
    result = CloakingFenceAnalyzer().analyze(FakeContext(dex_strings=[
        "getSimCountryIso", "Ljava/util/Locale;", "not_vpn_required", "invite_required=true",
    ]))
    assert result.meta == {}


def test_cap_is_an_explicit_gap(monkeypatch) -> None:
    monkeypatch.setattr(cloaking_fence, "_MAX_DEX_STRINGS", 1)
    result = CloakingFenceAnalyzer().analyze(FakeContext(dex_strings=["other", "invite_required"]))
    assert result.meta[DEX_TRUNCATED_META_KEY] is True
    assert result.meta["cloaking_fence"]["scan_capped"] is True
    assert result.meta["cloaking_fence"]["indicators_by_source"] == {}


def test_rule_tokens_do_not_cross_exact_sources() -> None:
    result = CloakingFenceAnalyzer().analyze(SourceContext([
        ("main", "classes.dex", ["Landroid/telephony/TelephonyManager;", "Ljava/util/Locale;"]),
        ("main", "classes2.dex", ["getCountry", "invite_required"]),
        ("extra", "classes.dex", ["getSimCountryIso", "vpn_required"]),
    ]))
    fence = result.meta["cloaking_fence"]
    assert fence["indicators_by_source"] == {
        "packaged_dex": ["invite"], "supplied_dex": ["vpn"],
    }
    assert build_digest({"meta": result.meta})["static_detection"] == result.meta
    assert not result.leads and not result.endpoints and not result.findings


def test_unlocated_pool_cannot_claim_indicators() -> None:
    result = CloakingFenceAnalyzer().analyze(FakeContext(dex_strings=["invite_required"]))
    assert result.meta == {}


def test_upstream_budget_gap_is_retained() -> None:
    ctx = SourceContext([])
    ctx.dex_decode_report = {"members": [{"reason_codes": ["record_count_budget"]}]}
    result = CloakingFenceAnalyzer().analyze(ctx)
    assert result.meta[DEX_TRUNCATED_META_KEY] is True
    assert result.meta["cloaking_fence"]["scan_capped"] is True
