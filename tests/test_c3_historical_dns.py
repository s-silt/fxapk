"""C3：历史被动 DNS 的物理隔离、时间窗作用域与闭环封顶。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fxapk.cli import app
from fxapk.core.admission import evaluate_evidence
from fxapk.core.closure import close_report
from fxapk.core.closure._shared import ClosureConfig
from fxapk.core.closure.historical import to_epoch_seconds, window_scope
from fxapk.core.closure.sources import _build_historical_resolution_targets
from fxapk.core.models import Confidence, Endpoint, Evidence, EvidenceScope, Lead, LeadCategory, Report
from fxapk.report import json as report_json

DOMAIN = "shop.evil-synthetic.test"
DAY = 86400
CREATED = "2026-01-01"
INCIDENT = to_epoch_seconds("2026-05-15")


def _endpoint(**enrichment: object) -> Endpoint:
    ep = Endpoint(kind="domain", value=DOMAIN)
    ep.enrichment.update({"rdap": {"created": CREATED}, **enrichment})
    return ep


def _history() -> dict[str, object]:
    return {
        "otx": {"passive_dns": [
            {"value": "8.8.8.8", "kind": "ip", "first_seen": "2026-05-01", "last_seen": "2026-06-30"},
            {"value": "8.8.4.4", "kind": "ip", "first_seen": "2026-06-01", "last_seen": "2026-06-30"},
            {"value": "1.1.1.1", "kind": "ip", "first_seen": "2025-01-01", "last_seen": "2025-12-31"},
            {"value": "183.192.65.101", "kind": "ip", "first_seen": "2026-05-01", "last_seen": "2026-06-30"},
            {"value": "10.0.0.8", "kind": "ip", "first_seen": "2026-05-01", "last_seen": "2026-06-30"},
            {"value": "223.5.5.5", "kind": "ip", "first_seen": "2026-05-01", "last_seen": "2026-06-30",
             "is_intercept_page": True},
            {"value": "cdn.synthetic.test", "kind": "domain", "last_seen": "2026-06-30"},
        ]},
        # VT 只给 last_seen：构不成区间。
        "virustotal": {"passive_dns": [
            {"value": "9.9.9.9", "kind": "ip", "last_seen": "2026-06-30"},
            {"value": "8.8.4.4", "kind": "ip", "last_seen": "2026-05-20"},
        ]},
    }


def test_epoch_conversion_uses_utc_day_boundaries() -> None:
    assert to_epoch_seconds("1970-01-02") == DAY
    assert to_epoch_seconds("1970-01-02T00:00:01Z") == DAY + 1
    assert to_epoch_seconds("1970-01-02T08:00:00+08:00") == DAY
    assert to_epoch_seconds("1970-01-02T00:00:00") == DAY  # 无时区按 UTC
    assert to_epoch_seconds(86400) == DAY and to_epoch_seconds("86400") == DAY
    for bad in (None, True, -1, "", "yesterday", "2026-13-01", 1.5):
        assert to_epoch_seconds(bad) is None


@pytest.mark.parametrize(("first", "last", "created", "incident", "covers"), [
    (10, 20, 5, 15, True),
    (10, 20, 10, 10, True),   # 边界：created == first == incident
    (10, 20, 5, 20, True),    # 边界：incident == last
    (10, 20, 5, 9, False),    # 案发早于首次观测
    (10, 20, 5, 21, False),   # 案发晚于末次观测
    (10, 20, 11, 15, False),  # 区间早于注册时间
    (None, 20, 5, 15, False),  # 只有 last_seen
    (10, 20, None, 15, False),
    (10, 20, 5, None, False),
])
def test_window_scope(first, last, created, incident, covers) -> None:
    scope, provenance = window_scope(first, last, created, incident)
    assert provenance["window_covers_incident"] is covers
    assert scope is (EvidenceScope.CASE_EVIDENCE if covers else EvidenceScope.BATCH_REFERENCE)


def test_history_lands_only_in_its_own_slot() -> None:
    ep = _endpoint(dns={"ips": ["8.8.8.8"]}, **_history())
    before = json.dumps({k: v for k, v in ep.enrichment.items()}, sort_keys=True)
    _build_historical_resolution_targets(ep, INCIDENT)
    block = ep.enrichment.pop("historical_resolution_targets")
    assert json.dumps(ep.enrichment, sort_keys=True) == before, "历史解析改写了其它富化字段"
    assert "resolved_ip_enrichment" not in ep.enrichment
    by_ip = {t["value"]: t for t in block["targets"]}
    assert set(by_ip) == {"8.8.8.8", "8.8.4.4", "9.9.9.9"}
    assert by_ip["8.8.8.8"]["scope"] == "case_evidence"
    assert by_ip["8.8.4.4"]["scope"] == "batch_reference", "不得把 VT 的 last_seen 与 OTX 的 first_seen 拼成区间"
    assert by_ip["9.9.9.9"]["scope"] == "batch_reference"
    assert all(t["closure_status"] == "partial" for t in block["targets"])
    assert block["summary"] == {
        "incident_at": INCIDENT, "created": to_epoch_seconds(CREATED), "records_seen": 9,
        "excluded_not_ip_or_nonpublic": 2, "excluded_intercept": 2, "excluded_pre_registration": 1,
        "case_evidence": 1, "batch_reference": 2,
    }
    evidence = by_ip["8.8.8.8"]["observations"][0]["evidence"]
    assert evidence["source"] == "historical-passive-dns"
    assert evidence["provenance"]["first_seen"] == to_epoch_seconds("2026-05-01")


def test_without_incident_everything_is_batch_reference() -> None:
    ep = _endpoint(**_history())
    _build_historical_resolution_targets(ep, None)
    assert {t["scope"] for t in ep.enrichment["historical_resolution_targets"]["targets"]} == {"batch_reference"}


def test_admission_requires_covering_window_for_closure_candidates() -> None:
    def ev(provenance: dict) -> Evidence:
        return Evidence(source="historical-passive-dns", location="otx", provenance=provenance)

    assert evaluate_evidence(ev({"window_covers_incident": True}), "closure_candidate").state == "allowed"
    verdict = evaluate_evidence(ev({"window_covers_incident": False}), "closure_candidate")
    assert verdict.state == "review" and "historical_window_not_covering_incident" in verdict.reason_codes
    assert evaluate_evidence(ev({}), "closure_candidate").state == "review"
    batch = Evidence(source="historical-passive-dns", location="otx", scope=EvidenceScope.BATCH_REFERENCE,
                     provenance={"window_covers_incident": True})
    assert evaluate_evidence(batch, "closure_candidate").state == "blocked"


def _report(ep: Endpoint) -> Report:
    ref = Evidence(source="dex", location="Lcom/example/Api;", snippet=ep.value)
    ep.evidences.append(ref)
    lead = Lead(category=LeadCategory.DOMAIN, value=ep.value, confidence=Confidence.HIGH, advice="建议调证",
                source_refs=[ref])
    return Report(package_name="com.example.synthetic", meta={"sample_sha256": "a" * 64, "tool_version": "1.5.4",
                  "ruleset_digest": "b" * 16}, leads=[lead], endpoints=[ep],
                  findings=[], analyzer_status=[{"name": "manifest", "status": "ran"}])


def test_closure_keeps_history_out_of_current_resolution() -> None:
    ep = _endpoint(dns={"ips": ["1.0.0.1"]}, **_history())
    closure = close_report(_report(ep), ClosureConfig(online=False, incident_at=INCIDENT), enrichers=[])
    target = next(t for t in closure["targets"] if t["value"] == DOMAIN)
    historical = {t["value"] for t in target["historical_resolution_targets"]["targets"]}
    assert historical == {"8.8.8.8", "8.8.4.4", "9.9.9.9"}
    assert target["resolved_ips"] == ["1.0.0.1"]
    assert set(ep.enrichment["resolved_ip_enrichment"]) == {"1.0.0.1"}
    assert ep.enrichment["dns"]["ips"] == ["1.0.0.1"]
    assert all(t["closure_status"] == "partial" for t in target["historical_resolution_targets"]["targets"])
    assert target["actual_service_operator"]["status"] == "unknown"


def test_case_close_cli_parses_incident_at(tmp_path: Path) -> None:
    report = _report(_endpoint(**_history()))
    path = tmp_path / "report.json"
    report_json.dump(report, path)
    bad = CliRunner().invoke(app, ["case", "close", str(path), "--offline", "--incident-at", "soon"])
    assert bad.exit_code == 2 and "--incident-at" in bad.output
    CliRunner().invoke(app, ["case", "close", str(path), "--offline", "--no-strict", "--incident-at", "2026-05-15"])
    closure = json.loads(path.read_text(encoding="utf-8"))["meta"]["closure"]
    target = next(t for t in closure["targets"] if t["value"] == DOMAIN)
    assert target["historical_resolution_targets"]["summary"]["incident_at"] == INCIDENT
    assert target["historical_resolution_targets"]["summary"]["case_evidence"] == 1
