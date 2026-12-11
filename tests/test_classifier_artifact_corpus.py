"""Checks for specimen-only free text in both production classification paths."""
from __future__ import annotations

import hashlib
from pathlib import Path
import warnings
from zipfile import ZipFile

import pytest

from fxapk.analyzers.classify import _build_signal_view, classify_app
from fxapk.analyzers.payment import PaymentAnalyzer
from fxapk.core._rd6_classifier import extract_signal_feature_dict, report_artifact_corpus
from fxapk.core.models import Endpoint, Evidence, Finding, Lead, LeadCategory, Report, Severity
from fxapk.core.observations import DexStringRecord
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


def _original_context(
    directory: Path, files: list[tuple[str, bytes]], *, dex_strings: list[str] | None = None,
    factory: type[FakeContext] = FakeContext,
) -> FakeContext:
    apk = directory / "inert.apk"
    with ZipFile(apk, "w") as archive, warnings.catch_warnings():
        warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
        for name, data in files:
            archive.writestr(name, data)
    # Models a legacy parser map that cannot report duplicate exact spellings.
    ctx = factory(apk_path=str(apk), files=dict(files), dex_strings=dex_strings)
    setattr(ctx, "sample_sha256", hashlib.sha256(apk.read_bytes()).hexdigest())
    return ctx


def _resource_report(directory: Path, text: str, *other: tuple[str, bytes]) -> Report:
    r = _report()
    observed = PaymentAnalyzer().analyze(_original_context(directory, [("assets/ui.txt", text.encode()), *other]))
    r.meta.update(observed.meta)
    r.leads.extend(observed.leads)
    r.endpoints.append(Endpoint("https://example.test/deposit", "url"))
    return r


def test_payment_producer_supplies_literals_not_rule_labels(tmp_path: Path) -> None:
    r = _resource_report(tmp_path, "USDT")
    assert r.meta["payment_matched_literals"] == [
        {"term": "USDT", "source": "resource", "member": "assets/ui.txt", "char_offset": 0}]
    assert report_artifact_corpus(r) == "usdt /deposit"
    assert _resource_report(tmp_path, "谨防 USDT").meta["payment_matched_literals"] == []


def test_weak_payment_literal_is_classification_input_not_independent_evidence(tmp_path: Path) -> None:
    r = _report()
    observed = PaymentAnalyzer().analyze(_original_context(tmp_path, [("assets/ui.txt", b"topup")]))
    assert observed.meta["payment_matched_literals"][0]["term"] == "topup"
    assert not observed.leads and not observed.findings and not observed.endpoints
    r.meta.update(observed.meta)
    classify_app(r)
    assert report_artifact_corpus(r) == "topup"
    assert r.meta["app_classification"]["type"] == "未定"
    assert not r.leads


def test_late_clean_clause_binds_just_that_occurrence_after_report_roundtrip(tmp_path: Path) -> None:
    text = "x" * 800 + "。谨防 充值。入口：充值。"
    r = report_from_dict(to_dict(_resource_report(tmp_path, text)))
    classify_app(r)
    assert r.meta["app_classification"]["type"] == "杀猪盘"
    restored = report_from_dict(to_dict(r))
    reference, = [ref for ref in restored.leads[-1].source_refs if ref.source == "resource"]
    assert reference.snippet == "充值"
    assert reference.location == reference.provenance["member_path"] == "assets/ui.txt"
    assert reference.locator == {"char_offset": text.rindex("充值"), "offset_unit": "decoded-text-codepoint"}


def test_warning_only_truncated_tail_and_unlocated_labels_never_unlock_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fxapk.analyzers import payment
    text = "intro。充值谨防。"
    monkeypatch.setattr(payment, "_MAX_RESOURCE_BYTES", len("intro。充值".encode()))
    r = _resource_report(tmp_path, text)
    assert not r.meta["payment_matched_literals"]
    r.meta["payment_matched_literals"] = ["充值", {"term": "充值", "source": "resource", "member": "a"}]
    classify_app(r)
    assert "充值" not in report_artifact_corpus(r)
    assert r.meta["app_classification"]["type"] == "未定"


class _Located(FakeContext):
    def dex_string_records(self):
        return (DexStringRecord(value, {"source_kind": "main", "member_path": "classes.dex"},
                 {"byte_offset": off, "offset_unit": "dex-bytes"})
                for value, off in zip(self.dex_strings(), (100, 200)))


def test_warning_first_dex_record_never_hides_or_lends_its_position_to_later_valid_match(tmp_path: Path) -> None:
    for ss, offset in [(["谨防 USDT", "USDT"], 200), (["USDT", "谨防 USDT"], 100)]:
        obs = PaymentAnalyzer().analyze(_original_context(
            tmp_path, [("classes.dex", b"")], dex_strings=ss, factory=_Located,
        ))
        receipt, = obs.meta["payment_matched_literals"]
        assert receipt == {"term": "USDT", "source": "dex", "member": "classes.dex",
                           "char_offset": 0, "string_data_offset": offset}
        assert obs.leads[0].source_refs[0].location == ss[0]  # historical first hit is unchanged
    unlocated = PaymentAnalyzer().analyze(FakeContext(dex_strings=["USDT"]))
    assert unlocated.leads and not unlocated.meta["payment_matched_literals"]


@pytest.mark.parametrize("alias", [
    "assets/ui.txt", "assets/./ui.txt", "assets/ui.txt/", "assets/ui.txt/child",
])
def test_payment_resource_aliases_refuse_only_the_conflicted_target(tmp_path: Path, alias: str) -> None:
    r = _resource_report(tmp_path, "USDT", (alias, b"USDT"), ("assets/UI.txt", b"topup"))
    assert r.meta["payment_matched_literals"] == [
        {"term": "topup", "source": "resource", "member": "assets/UI.txt", "char_offset": 0}]
    # Legacy strong payment lead is scoped and unchanged by the classifier's stronger gate.
    assert r.leads[0].source_refs[0].location == "assets/ui.txt"


@pytest.mark.parametrize("alias,allowed", [
    ("classes.dex", False), ("./classes.dex", False), ("classes.dex/", False), ("Classes.dex", True),
])
def test_payment_dex_receipts_share_exact_member_identity(tmp_path: Path, alias: str, allowed: bool) -> None:
    ctx = _original_context(tmp_path, [("classes.dex", b""), (alias, b"")],
                            dex_strings=["USDT"], factory=_Located)
    obs = PaymentAnalyzer().analyze(ctx)
    assert bool(obs.meta["payment_matched_literals"]) is allowed
    assert len(obs.leads) == 1 and obs.leads[0].source_refs[0].location == "USDT"


def test_payment_literal_proof_requires_bound_original_even_with_existing_parser_match(tmp_path: Path) -> None:
    ctx = _original_context(tmp_path, [("assets/ui.txt", b"USDT")])
    Path(ctx.apk_path).write_bytes(b"other input")
    obs = PaymentAnalyzer().analyze(ctx)
    assert obs.leads and not obs.meta["payment_matched_literals"]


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
