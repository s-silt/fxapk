"""Explicit endpoint-invocation budgets apply to both enrichment entry paths."""
import pytest
from fxapk.core.enrichment import enrich_selected_targets
from fxapk.core.models import Endpoint, EnrichmentResult, Evidence, EvidenceScope
from fxapk.core.registry import BaseEnricher


class SyntheticSource(BaseEnricher):
    name = "synthetic_source"
    applies_to = ["domain"]

    def __init__(self):
        self.calls = []

    def enrich(self, endpoint):
        self.calls.append(endpoint.value)
        return EnrichmentResult(provider=self.name, ok=True, data={"value": "synthetic"})


@pytest.mark.parametrize("close", [False, True])
@pytest.mark.parametrize("limit", [0, 2, 10])
def test_explicit_budget_is_enforced_before_any_source_invocation(close, limit):
    source = SyntheticSource()
    endpoints = [Endpoint(kind="domain", value=f"item-{i}.invalid") for i in range(5)]
    enrich_selected_targets(endpoints, [source], include_case_close=close,
                            provider_limits={source.name: limit})
    assert len(source.calls) == min(limit, 5)
    for ep in endpoints[limit:]:
        assert ep.enrichment["source_status"][source.name] == {
            "status": "skipped", "reason": "provider_budget_exhausted"}


@pytest.mark.parametrize("limit", [True, -1, 1.5, "3"])
def test_invalid_budget_never_falls_back_to_unlimited(limit):
    source = SyntheticSource()
    with pytest.raises(ValueError, match="invalid_provider_budget"):
        enrich_selected_targets([Endpoint(kind="domain", value="example.invalid")], [source],
                                include_case_close=True, provider_limits={source.name: limit})
    assert source.calls == []


def test_budget_is_shared_across_separate_target_calls():
    from fxapk.core.enrichment_budget import EnrichmentBudget
    budget = EnrichmentBudget(total=2)
    source = SyntheticSource()
    endpoints = [Endpoint(kind="domain", value=f"item-{i}.invalid") for i in range(5)]
    for ep in endpoints:
        enrich_selected_targets([ep], [source], include_case_close=True, budget=budget)
    assert len(source.calls) == 2
    assert budget.snapshot()["admitted"] == 2
    assert budget.snapshot()["denied_by_provider"] == {source.name: 3}
    assert budget.snapshot()["account_credit_budget_enforced"] is False


def test_budget_admission_is_thread_safe():
    from concurrent.futures import ThreadPoolExecutor
    from fxapk.core.enrichment_budget import EnrichmentBudget
    budget = EnrichmentBudget(total=37, providers={"synthetic": 23})
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda _: budget.admit("synthetic"), range(500)))
    assert sum(outcomes) == 23
    assert budget.snapshot()["admitted"] == 23


def test_zero_budget_case_close_records_skips_without_network():
    from fxapk.core.closure import ClosureConfig, close_report
    from tests.test_closure import _endpoint, _report
    source = SyntheticSource()
    ep = _endpoint("api.example.test", kind="domain", runtime=True, target=True, payload=True)
    report = _report(ep)
    result = close_report(report, ClosureConfig(max_source_calls=0), enrichers=[source])
    assert source.calls == []
    assert result["source_budget"]["admitted"] == 0
    assert result["source_budget"]["total_limit"] == 0
    assert len(result["targets"]) == 1
    assert result["source_budget"]["denied_by_provider"] == {source.name: 1}


def test_closure_budget_cannot_reset_for_resolved_ips(monkeypatch):
    from fxapk.core.closure import ClosureConfig, close_report, sources
    from tests.test_closure import _endpoint, _report, _FakeEnricher
    monkeypatch.setattr(sources, "_normalized_public_ip", lambda value: str(value).strip())
    domain = _endpoint("api.example.test", kind="domain", runtime=True, target=True, payload=True)
    dns = _FakeEnricher("dns", ["domain"], {"ips": ["198.51.100.10", "198.51.100.11"]})
    ip_source = _FakeEnricher("ip_rdap", ["ip"], {"netname": "SYNTHETIC"})
    result = close_report(_report(domain), ClosureConfig(max_source_calls=2, require_dynamic=False),
                          enrichers=[dns, ip_source])
    assert len(dns.calls) + len(ip_source.calls) == 2
    assert result["source_budget"]["admitted"] == 2
    assert result["source_budget"]["denied_by_provider"] == {"ip_rdap": 1}
    assert len(domain.enrichment["resolved_ip_enrichment"]) == 2
    assert domain.enrichment["resolved_ip_enrichment"]["198.51.100.11"]["source_status"]["ip_rdap"] == {
        "status": "skipped", "reason": "run_source_budget_exhausted"}


def test_provider_allocation_is_stable_and_round_robins_sources():
    def endpoint(value: str, member: str) -> Endpoint:
        return Endpoint(
            kind="domain",
            value=value,
            evidences=[
                Evidence(
                    source="runtime-pcap",
                    location="pcap-dns",
                    scope=EvidenceScope.CASE_EVIDENCE,
                    provenance={"member_sha256": member * 64, "member_path": f"{member}.pcap"},
                    locator={"frame": 1},
                    structure_status="parsed",
                    reference_status="referenced",
                    reachability="observed",
                )
            ],
        )

    first = [
        endpoint("decoy-a.example.test", "a"),
        endpoint("decoy-b.example.test", "a"),
        endpoint("independent.example.test", "b"),
    ]
    second = list(reversed(first))
    allocations: list[set[str]] = []
    for values in (first, second):
        source = SyntheticSource()
        enrich_selected_targets(
            values,
            [source],
            include_case_close=True,
            provider_limits={source.name: 2},
        )
        allocations.append(set(source.calls))

    assert allocations[0] == allocations[1]
    assert "independent.example.test" in allocations[0]
    assert len(allocations[0]) == 2


@pytest.mark.parametrize(
    ("data", "error", "expected_status"),
    [
        ({"_source_status": "no_record"}, None, "no_record"),
        ({"_source_status": "disabled"}, None, "disabled"),
        ({"_source_status": "skipped"}, None, "skipped"),
        ({}, "no_record", "no_record"),
        ({}, None, "failed"),
        ({"value": "stale"}, "boom", "failed"),
    ],
)
def test_non_hit_source_status_not_flipped_to_failed_when_not_ok(
    data: dict[str, object], error: str | None, expected_status: str
) -> None:
    class _FixedSource(BaseEnricher):
        name = "dns_like"
        applies_to = ["domain"]

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            return EnrichmentResult(provider=self.name, ok=False, data=dict(data), error=error or "")

    ep = Endpoint(kind="domain", value="absent.example.test")
    enrich_selected_targets([ep], [_FixedSource()], include_case_close=True)
    assert ep.enrichment["source_status"]["dns_like"]["status"] == expected_status


@pytest.mark.parametrize("close", [False, True])
def test_provider_budget_exhausted_retires_stale_top_level_payload(close: bool) -> None:
    from fxapk.core.enrichment import mark_enrichment_unexecuted

    source = SyntheticSource()
    ep = Endpoint(
        kind="domain",
        value="cached.example.test",
        enrichment={
            source.name: {"value": "stale"},
            "source_status": {source.name: {"status": "hit"}},
        },
    )
    enrich_selected_targets([ep], [source], include_case_close=close, provider_limits={source.name: 0})
    assert source.name not in ep.enrichment
    assert ep.enrichment["source_status"][source.name] == {
        "status": "skipped",
        "reason": "provider_budget_exhausted",
    }
    assert any(
        item.get("provider") == source.name
        and item.get("invalidated_because") == "provider_budget_exhausted"
        for item in ep.enrichment.get("enrichment_history", [])
    )

    ep2 = Endpoint(
        kind="domain",
        value="unmarked.example.test",
        enrichment={source.name: {"value": "stale2"}},
    )
    mark_enrichment_unexecuted([ep2], [source], status="skipped", reason="provider_budget_exhausted")
    assert source.name not in ep2.enrichment
    assert ep2.enrichment["source_status"][source.name]["reason"] == "provider_budget_exhausted"


def test_configured_helpers_agree_on_product_check_and_credential_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.core.batch_enrich import _is_configured
    from fxapk.core.closure.sources import _source_is_configured
    from fxapk.core.enrichment import _provider_configured, provider_is_configured

    class _Slotted(BaseEnricher):
        name = "quake"
        applies_to = ["ip"]
        required_env = ("FXAPK_QUAKE_KEY", "FXAPK_QUAKE_KEY2")
        requires_product_check = False
        explicitly_selected = False
        credential_slot = 2

        def enrich(self, endpoint: Endpoint) -> EnrichmentResult:
            return EnrichmentResult(provider=self.name, ok=True, data={})

    monkeypatch.setenv("FXAPK_QUAKE_KEY", "SYNTHETIC_1")
    monkeypatch.delenv("FXAPK_QUAKE_KEY2", raising=False)
    adapter = _Slotted()
    for fn in (provider_is_configured, _provider_configured, _source_is_configured):
        assert fn(adapter) is False
    assert _is_configured(adapter, {"FXAPK_QUAKE_KEY": "SYNTHETIC_1"}) is False

    monkeypatch.setenv("FXAPK_QUAKE_KEY2", "SYNTHETIC_2")
    for fn in (provider_is_configured, _provider_configured, _source_is_configured):
        assert fn(adapter) is True
    assert _is_configured(adapter, {"FXAPK_QUAKE_KEY2": "SYNTHETIC_2"}) is True

    for bad_slot in (-1, 3, True, False, "2", 1.5, None):
        adapter.credential_slot = bad_slot  # type: ignore[assignment]
        assert provider_is_configured(adapter) is False
    adapter.credential_slot = 0  # 0 = 首个已配置（对齐 commands/enrich.py:198）
    assert provider_is_configured(adapter) is True
    adapter.requires_product_check = True
    for fn in (provider_is_configured, _provider_configured, _source_is_configured):
        assert fn(adapter) is False
    adapter.explicitly_selected = True
    for fn in (provider_is_configured, _provider_configured, _source_is_configured):
        assert fn(adapter) is True
