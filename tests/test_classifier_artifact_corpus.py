"""Checks for specimen-only free text in both production classification paths."""
from __future__ import annotations

from fxapk.analyzers.classify import _build_signal_view, classify_app
from fxapk.analyzers.payment import PaymentAnalyzer
from fxapk.core._rd6_classifier import extract_signal_feature_dict, report_artifact_corpus
from fxapk.core.models import Endpoint, Evidence, Finding, Lead, LeadCategory, Report, Severity
from fxapk.core.report_io import report_from_dict
from fxapk.report.json import to_dict
from tests.conftest import FakeContext


def _report() -> Report:
    return Report(package_name="inert.fixture", meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[])


def test_templates_and_unlocated_values_are_not_witnesses() -> None:
    r = _report()
    term = "虚假投资/刷单"
    r.findings.append(Finding("fixture", term, Severity.LOW, "note", term, term))
    r.leads.append(Lead(LeadCategory.PAYMENT, term, notes=term,
                        source_refs=[Evidence("resource", "fixture", term)]))
    r.meta["payment_keywords"] = [term]
    r.endpoints.append(Endpoint("https://example.test/info?comment=" + term, "url"))
    bits = extract_signal_feature_dict(r)
    assert bits["text_invest_finance"] == bits["text_task_rebate"] == 0
    assert "刷单" not in _build_signal_view(r).corpus
    classify_app(r)
    assert r.meta["app_classification"]["type"] == "未定"


def test_literal_label_path_and_located_lead_survive() -> None:
    for source in ("uni_app_name", "endpoint", "lead"):
        r = _report()
        term = "连单任务"
        url = "https://example.test/" + term
        if source == "uni_app_name":
            r.meta["uni_app_name"] = term
        elif source == "endpoint":
            r.endpoints.append(Endpoint(url, "url"))
        else:
            r.leads.append(Lead(LeadCategory.DOMAIN, url, source_refs=[Evidence(
                "resource", "fixture", url, provenance={"extractor": "endpoints-v1", "member_path": "assets/inert"},
                locator={"byte_offset": 10, "offset_unit": "byte"},
            )]))
        assert term in _build_signal_view(r).corpus
        assert extract_signal_feature_dict(r)["text_task_rebate"] == 1


def test_payment_producer_supplies_literals_not_rule_labels() -> None:
    r = _report()
    observed = PaymentAnalyzer().analyze(FakeContext(dex_strings=["USDT"]))
    r.meta.update(observed.meta)
    r.leads.extend(observed.leads)
    assert observed.meta["payment_matched_literals"] == ["USDT"]
    assert report_artifact_corpus(r) == "usdt"
    assert PaymentAnalyzer().analyze(FakeContext(dex_strings=["谨防 USDT"])).meta["payment_matched_literals"] == []


def test_weak_payment_literal_is_classification_input_not_independent_evidence() -> None:
    r = _report()
    observed = PaymentAnalyzer().analyze(FakeContext(dex_strings=["topup"]))
    assert observed.meta["payment_matched_literals"] == ["topup"]
    assert not observed.leads and not observed.findings and not observed.endpoints
    r.meta.update(observed.meta)
    classify_app(r)
    assert report_artifact_corpus(r) == "topup"
    assert r.meta["app_classification"]["type"] == "未定"
    assert not r.leads


def test_new_native_display_label_does_not_expand_the_frozen_v1_inputs() -> None:
    r = _report()
    r.meta["app_name"] = "连单任务"
    assert report_artifact_corpus(r) == ""
    assert extract_signal_feature_dict(r)["text_task_rebate"] == 0


def test_lead_requires_original_position_and_warning_clean_label() -> None:
    r = _report()
    term = "连单任务"
    url = "https://example.test/" + term
    r.meta["uni_app_name"] = "反诈提醒：" + term
    for locator in ({}, {"byte_offset": 10}, {"byte_offset": -1, "offset_unit": "byte"},
                    {"byte_offset": True, "offset_unit": "byte"}, {"char_offset": 10, "offset_unit": "byte"}):
        r.leads.append(Lead(LeadCategory.DOMAIN, url, source_refs=[Evidence(
            "resource", "fixture", url, provenance={"extractor": "endpoints-v1", "member_path": "assets/inert"},
            locator=locator,
        )]))
    assert report_artifact_corpus(r) == ""
    assert extract_signal_feature_dict(r)["text_task_rebate"] == 0


def test_typed_located_lead_survives_real_json_report_adapter() -> None:
    r = _report()
    term = "连单任务"
    url = "https://example.test/" + term
    r.leads.append(Lead(LeadCategory.DOMAIN, url, source_refs=[Evidence(
        "resource", "assets/inert", url, provenance={"extractor": "endpoints-v1", "member_path": "assets/inert"},
        locator={"char_offset": 0, "offset_unit": "decoded-text-codepoint"},
    )]))
    raw = to_dict(r)
    assert term not in report_artifact_corpus(raw)
    restored = report_from_dict(raw)
    assert term in report_artifact_corpus(restored)
    assert extract_signal_feature_dict(r) == extract_signal_feature_dict(restored)
