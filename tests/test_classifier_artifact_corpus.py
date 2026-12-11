"""Exclude explanatory prose without altering established payment classification."""
from __future__ import annotations

from pathlib import Path
from typing import cast
from zipfile import ZipFile

import pytest

from fxapk.analyzers.classify import _build_signal_view, classify_app
from fxapk.analyzers.payment import PaymentAnalyzer
from fxapk.core._rd6_classifier import extract_signal_feature_dict
from fxapk.core.apk import load_apk
from fxapk.core.context import AnalysisContext
from fxapk.core.models import (
    AnalysisConfig, ComponentSet, Endpoint, Finding, Lead, LeadCategory, Report, Severity,
)
from fxapk.core.report_io import report_from_dict
from fxapk.core.snapshot import SnapshotContext
from fxapk.report.json import to_dict
from tests.test_native_app_labels import _local_fixture


def _report() -> Report:
    return Report(package_name="inert.fixture", meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[])


@pytest.mark.parametrize("roundtrip", [False, True])
def test_explanatory_prose_is_not_classification_observation(roundtrip: bool) -> None:
    report = _report()
    report.findings.append(Finding("manifest", "Test finding", Severity.LOW,
                                   "note", "虚假投资/刷单", "虚假投资/刷单"))
    report.leads.append(Lead(LeadCategory.PAYMENT, "Inert label", notes="虚假投资/刷单"))
    if roundtrip:
        report = report_from_dict(to_dict(report))
    features = extract_signal_feature_dict(report)
    assert features["text_invest_finance"] == features["text_task_rebate"] == 0
    assert "刷单" not in _build_signal_view(report).corpus
    classify_app(report)
    assert report.meta["app_classification"]["type"] == "未定"
    assert report.meta["app_classification"]["score"] == 0
    assert len(report.leads) == 1


@pytest.mark.parametrize("split", [False, True])
def test_existing_payment_keyword_path_works_for_apk_and_pathless_split(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, split: bool,
) -> None:
    files = {"assets/ui.txt": "充值".encode()}
    config = AnalysisConfig(online=False)
    if split:
        # Verified split loaders hand analyzers an in-memory, pathless file view.
        ctx = SnapshotContext(
            package_name="inert.fixture", manifest_xml="", platform="android", config=config,
            apk_path="", extra_dex_paths=[], jadx_cache_root=None, jadx_baseline_index=None,
            permissions=[], components=ComponentSet(), dex_strings=(),
            file_list=list(files), native_libs=[], certificates=[], files=files,
            declared_sizes={name: len(content) for name, content in files.items()},
        )
    else:
        for key in ("FXAPK_PARSER_TIMEOUT_SEC", "FXAPK_PARSER_MEMORY_MB", "FXAPK_PARSER_OUTPUT_MB"):
            monkeypatch.delenv(key, raising=False)
        apk = _local_fixture(tmp_path)
        with ZipFile(apk, "a") as archive:
            for name, content in files.items():
                archive.writestr(name, content)
        ctx = load_apk(str(apk), config)
    payment = PaymentAnalyzer().analyze(cast("AnalysisContext", ctx))
    assert not payment.leads  # Weak keywords don't independently spawn a payment lead.
    assert any("充值" in label for label in payment.meta["payment_keywords"])
    assert "payment_matched_literals" not in payment.meta
    report = _report()
    report.meta.update(payment.meta)
    report.endpoints.append(Endpoint("https://example.test/deposit", "url"))
    report = report_from_dict(to_dict(report))
    # The frozen RD6 text feature does not treat the ordinary recharge label as investment.
    assert extract_signal_feature_dict(report)["text_invest_finance"] == 0
    classify_app(report)
    assert report.meta["app_classification"]["type"] == "杀猪盘"
    assert report.meta["app_classification"]["score"] == 3
