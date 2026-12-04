"""Synthetic infrastructure cohosting is not evidence of an operator."""

from __future__ import annotations

from typing import Any, cast

from fxapk.attribution.graph import build_infrastructure_graph
from fxapk.core.closure import close_report
from fxapk.core.closure._shared import ClosureConfig
from fxapk.core.closure.layers import assemble_target_closure
from fxapk.core.closure.sources import _set_attribution
from fxapk.core.infra import ADVICE_INVESTIGATE
from fxapk.core.models import Endpoint, Evidence, Lead, LeadCategory, Report
from tests.attribution_graph_fakes import cert, domain, evidence, ip

_SHARED_IP = "192.0.2.17"


def _target(endpoint: Endpoint) -> dict[str, Any]:
    _set_attribution(endpoint)
    target = assemble_target_closure(endpoint)
    assert target["status"] == "partial"
    assert target["actual_service_operator"] == {"status": "unknown", "evidence": {}}
    assert cast(dict[str, object], target["origin"])["status"] != "complete"
    for entry in endpoint.enrichment.get("attribution", {}).get("ips", []):
        assert entry["service_operator"]["name"] is None
    return target


def test_same_ip_different_ports_remain_distinct_services() -> None:
    source = {"services": [{"port": 443}, {"port": 8443}]}
    target = _target(Endpoint(value=_SHARED_IP, kind="ip", enrichment={"censys": source}))
    services = target["layers"]["hosting_delivery"]["evidence"]["services"]
    assert {row["port"] for row in services} == {443, 8443}
    graph = build_infrastructure_graph(
        artifact_id="synthetic",
        extra_evidence=[
            evidence(id=f"port-{port}", type="network_flow", target=ip(_SHARED_IP), value=f"tcp/{port}")
            for port in (443, 8443)
        ],
    )
    assert len(graph.nodes) == 2
    assert {edge.relation.value for edge in graph.edges} == {"contacted"}


def test_same_cdn_different_tenants_keep_distinct_distributions() -> None:
    for tenant in ("d111111abcdef8", "d222222abcdef8"):
        distribution = ".".join((tenant, "cloudfront", "net"))
        endpoint = Endpoint(
            value=distribution,
            kind="domain",
            enrichment={"dns": {"ips": [_SHARED_IP]}, "source_status": {"dns": {"status": "hit"}}},
        )
        target = _target(endpoint)
        assert target["origin"]["required"] is True
        assert target["origin"]["status"] == "missing"
        assert target["origin"]["edge_provider"] == "Amazon CloudFront"
        assert target["origin"]["distribution_domain"] == distribution
        assert "origin" in target["gaps"]


def test_same_certificate_different_businesses_make_no_domain_join() -> None:
    businesses = ("shop.example.org", "clinic.example.net")
    fingerprint = "a" * 64
    graph = build_infrastructure_graph(
        artifact_id="synthetic",
        extra_evidence=[
            evidence(id=f"san-{i}", type="cert_san_dns", target=cert(fingerprint), value=host, source="censys")
            for i, host in enumerate(businesses)
        ],
    )
    assert {edge.target_value for edge in graph.edges} == set(businesses)
    assert {edge.relation.value for edge in graph.edges} == {"certifies"}
    for host in businesses:
        _target(Endpoint(value=host, kind="domain", enrichment={"tls": {"spki_sha256": fingerprint}}))


def test_stale_ip_association_stays_history_not_current_resolution() -> None:
    host = "historical.example.org"
    record = {"value": _SHARED_IP, "kind": "ip", "first_seen": "2020-01-01", "last_seen": "2020-02-01"}
    endpoint = Endpoint(
        value=host, kind="domain", evidences=[Evidence(source="dex", location="classes.dex")],
        enrichment={"otx": {"passive_dns": [record]}},
    )
    lead = Lead(category=LeadCategory.DOMAIN, value=host, advice=ADVICE_INVESTIGATE)
    report = Report(
        package_name="org.example.synthetic", meta={}, leads=[lead],
        endpoints=[endpoint], findings=[], analyzer_status=[],
    )
    close_report(report, ClosureConfig(online=False))
    text = " ".join(lead.evidence_to_obtain)
    assert _SHARED_IP in text and "2020-02-01" in text
    assert _SHARED_IP not in endpoint.enrichment.get("dns", {}).get("ips", [])
    assert _SHARED_IP not in endpoint.enrichment.get("resolved_ip_enrichment", {})
    assert _SHARED_IP not in _target(endpoint).get("resolved_ips", [])


def test_offline_snapshot_hit_cannot_supply_the_bgp_closure_layer() -> None:
    baseline = _target(Endpoint(value=_SHARED_IP, kind="ip"))
    # Normalized hit at the adapter boundary; the reader has separate fixture tests.
    snapshot = {
        "source": "offline_bgp_snapshot",
        "advisory_only": True,
        "status": "hit",
        "snapshot_date": "2023-11-14",
        "network_topology": {"origin_asns": [64500], "prefix": "192.0.2.0/24"},
        "cloud_product": {"role": "cloud_vm", "can_be_origin": True},
    }
    observed = _target(Endpoint(value=_SHARED_IP, kind="ip", enrichment={"offline_bgp_snapshot": snapshot}))
    assert observed == baseline


def test_sample_label_and_organization_name_do_not_identify_operator() -> None:
    name = "Atelier Fictif"
    graph = build_infrastructure_graph(
        artifact_id=name,
        extra_evidence=[
            evidence(
                id="same-name", type="service_org", target=domain("atelier.example.org"),
                value=name, source="shodan",
            )
        ],
    )
    assert not any("operat" in edge.relation.value or "own" in edge.relation.value for edge in graph.edges)
    target = _target(Endpoint(
        value=_SHARED_IP, kind="ip",
        enrichment={
            "censys": {"autonomous_system": {"organization": name}},
            "sample_language": "fr",
            "sample_label": name,
        },
    ))
    assert any(
        row["name"] == name for row in target["layers"]["hosting_delivery"]["evidence"]["provider_candidates"]
    )
