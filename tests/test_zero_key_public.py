"""C1：免凭据公开被动源（``zero_key_public``）在普通联网分析里运行；``bgp_topology`` 只在结案 / 批量富化运行。"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from fxapk.core import origin_enrichment, pipeline
from fxapk.core.closure import sources
from fxapk.core.closure._shared import ClosureConfig
from fxapk.core.enrichment import enrich_selected_targets
from fxapk.core.enrichment_budget import EnrichmentBudget
from fxapk.core.models import AnalysisConfig, Endpoint, EnrichmentResult
from fxapk.core.registry import BaseEnricher, deferred_to_case_close, discover_enrichers
from fxapk.enrichers.bgp_topology import BgpTopologyEnricher
from fxapk.enrichers.infrastructure import InternetDbEnricher


class _Response:
    status_code = 200
    url = "https://internetdb.shodan.io/1.1.1.1"
    content = b"{}"
    headers: dict[str, str] = {}

    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._body


class _Session:
    def __init__(self, body: dict[str, Any]) -> None:
        self.body = body
        self.urls: list[str] = []

    def get(self, url: str, **_kwargs: Any) -> _Response:
        self.urls.append(url)
        return _Response(self.body)


def _bgp() -> list[Any]:
    return [e for e in discover_enrichers() if e.name == "bgp_topology"]


def test_default_online_set_matches_the_roadmap() -> None:
    by_name = {e.name: e for e in discover_enrichers()}
    for name in ("internetdb", "asn", "certs", "rdap", "ip_rdap", "dns"):
        assert by_name[name].zero_key_public is True, name
        assert not deferred_to_case_close(by_name[name]), name
    # 带 Key 的被动源、未列入的免 Key 结案源与 bgp_topology 仍推迟到结案。
    for name in ("shodan", "fofa", "ripestat_bgp", "bgp_topology"):
        assert deferred_to_case_close(by_name[name]), name


def test_internetdb_runs_in_ordinary_analysis_instead_of_deferring() -> None:
    session = _Session({"ip": "1.1.1.1", "ports": [443], "hostnames": [], "cpes": [], "tags": [], "vulns": []})
    endpoint = Endpoint(kind="ip", value="1.1.1.1")
    enrich_selected_targets([endpoint], [InternetDbEnricher(session=session)], include_case_close=False)
    assert session.urls == ["https://internetdb.shodan.io/1.1.1.1"]
    status = endpoint.enrichment["source_status"]["internetdb"]
    assert status.get("reason") != "deferred_case_close"
    assert endpoint.enrichment["internetdb"]["ports"] == [443]


def test_internetdb_follows_the_second_pass_jurisdiction_gate() -> None:
    # 第①遍只跑 attribution 源；internetdb 与 shodan 同属第②遍，只对境外 + 未知端点运行。
    session = _Session({"ip": "1.1.1.1", "ports": [443]})
    endpoint = Endpoint(kind="ip", value="1.1.1.1")
    enrich_selected_targets([endpoint], [InternetDbEnricher(session=session)], include_case_close=False,
                            phases=frozenset({"attribution"}))
    assert session.urls == []
    assert endpoint.enrichment["source_status"]["internetdb"]["reason"] == "phase_excluded"


def test_bgp_topology_runs_only_at_case_close_and_keeps_its_rate_policy_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FXAPK_HTTP_RATE_LIMITS", raising=False)
    bgp = _bgp()
    assert bgp and bgp[0].case_close_only and not bgp[0].zero_key_public
    ordinary = Endpoint(kind="ip", value="1.1.1.1")
    enrich_selected_targets([ordinary], bgp, include_case_close=False)
    assert ordinary.enrichment["source_status"]["bgp_topology"] == {"status": "skipped", "reason": "deferred_case_close"}
    # 结案路径会调度它；未为两个 origin 配置 FXAPK_HTTP_RATE_LIMITS 时，请求前即记 disabled。
    closing = Endpoint(kind="ip", value="1.1.1.1")
    enrich_selected_targets([closing], bgp, include_case_close=True)
    assert closing.enrichment["source_status"]["bgp_topology"]["status"] == "disabled"


def test_deep_enrich_in_ordinary_analysis_does_not_run_bgp_topology(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class _Counting(BgpTopologyEnricher):
        def enrich(self, ep: Endpoint) -> Any:
            calls.append(ep.value)
            raise AssertionError("bgp_topology ran in ordinary analysis")

    endpoint = Endpoint(kind="ip", value="1.1.1.1")
    state = SimpleNamespace(config=AnalysisConfig(online=True, deep_enrich=True), meta={}, endpoints=[endpoint],
                            enricher_status=[])
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _eps: [endpoint])
    monkeypatch.setattr(pipeline, "discover_enrichers", lambda: [_Counting()])
    pipeline._stage_enrich(state)  # type: ignore[arg-type]
    assert calls == []
    assert endpoint.enrichment["source_status"]["bgp_topology"] == {"status": "skipped", "reason": "deferred_case_close"}


def test_topology_without_rate_policy_does_not_spend_case_close_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FXAPK_HTTP_RATE_LIMITS", raising=False)
    calls: list[str] = []

    class _Other(BaseEnricher):
        name = "ref_provider"
        applies_to = ["ip"]

        def enrich(self, ep: Endpoint) -> EnrichmentResult:
            calls.append(ep.value)
            return EnrichmentResult(provider=self.name, ok=True, data={"_source_status": "no_record"})

    endpoint = Endpoint(kind="ip", value="1.1.1.1")
    # 总预算只够 1 次调用：拓扑源缺速率策略不得占用它。
    enrich_selected_targets([endpoint], [*_bgp(), _Other()], include_case_close=True, budget=EnrichmentBudget(total=1))
    assert calls == ["1.1.1.1"]
    assert endpoint.enrichment["source_status"]["bgp_topology"] == {"status": "disabled", "error_type": "rate_policy_missing"}


def test_topology_hit_clears_the_stale_supplemental_status() -> None:
    endpoint = Endpoint(kind="ip", value="1.1.1.1")
    endpoint.enrichment["supplemental_source_status"] = {"bgp_topology": {"status": "disabled"}}
    endpoint.enrichment["source_status"] = {"bgp_topology": {"status": "hit"}}
    sources._ensure_source_status_coverage(endpoint, [], ClosureConfig())
    assert endpoint.enrichment["source_status"]["bgp_topology"]["status"] == "hit"
    assert "supplemental_source_status" not in endpoint.enrichment


def test_origin_check_enrichment_does_not_offer_case_close_strict_sources(tmp_path: Path) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("1.1.1.1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown providers: bgp_topology"):
        origin_enrichment._execute_origin_batch(
            target_file=targets, destination=tmp_path / "out", dry_run=True, max_targets=1, stage="all",
            providers="bgp_topology", credential_slot=0, case_id="", retain_responses=False,
        )


def test_deeply_nested_rate_configuration_is_recorded_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FXAPK_HTTP_RATE_LIMITS", "[" * 16000 + "]" * 16000)
    endpoint = Endpoint(kind="ip", value="1.1.1.1")
    enrich_selected_targets([endpoint], _bgp(), include_case_close=True)
    assert endpoint.enrichment["source_status"]["bgp_topology"] == {
        "status": "failed", "error_type": "invalid_rate_configuration",
    }
