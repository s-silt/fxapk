"""样本容器条目时间摘要：占位时间排除、单次构建判定、NRD 小节与流水线、闭环接线。"""

from __future__ import annotations

import calendar
import copy
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import container_time
from fxapk.core.apk import load_apk
from fxapk.core.closure import close_report
from fxapk.core.closure._shared import ClosureConfig
from fxapk.core.closure.expansion import NRD_WINDOW_SECONDS, registration_age
from fxapk.core.closure.historical import to_epoch_seconds
from fxapk.core.container_time import (
    MAX_DIRECTORY_ENTRIES,
    container_build_epoch,
    container_entry_time,
    summarize_entry_times,
)
from fxapk.core.models import AnalysisConfig
from fxapk.core.pipeline import run as run_pipeline
from tests.test_c3_historical_dns import DOMAIN, _endpoint, _report
from tests.test_dex_string_deobf import _build_all_patterns_dex, _minimal_axml

STAMP = (2026, 9, 8, 8, 48, 38)


def test_summary_of_a_single_build_session() -> None:
    summary = summarize_entry_times([STAMP] * 1000)
    assert summary == {
        "basis": "zip_central_directory_mtime", "timezone": "unknown", "entries": 1000, "placeholder_entries": 0,
        "earliest": "2026-09-08T08:48:38", "latest": "2026-09-08T08:48:38", "single_session": True,
    }


def test_placeholder_and_invalid_times_are_counted_not_used() -> None:
    odd = [(1980, 0, 0, 0, 0, 0), (1981, 1, 1, 1, 1, 2), (2009, 1, 1, 0, 0, 0), (2026, 2, 30, 0, 0, 0)]
    summary = summarize_entry_times([STAMP] * 1000 + odd)
    assert summary is not None
    assert (summary["entries"], summary["placeholder_entries"]) == (1004, 4)
    assert summary["earliest"] == summary["latest"] == "2026-09-08T08:48:38" and summary["single_session"] is True
    only_placeholders = summarize_entry_times(odd)
    assert only_placeholders is not None
    assert only_placeholders["earliest"] is None and only_placeholders["latest"] is None
    assert only_placeholders["single_session"] is False
    assert summarize_entry_times([]) is None


def test_single_session_window_is_one_day() -> None:
    one_day = summarize_entry_times([(2026, 9, 8, 0, 0, 0), (2026, 9, 9, 0, 0, 0)])
    over = summarize_entry_times([(2026, 9, 8, 0, 0, 0), (2026, 9, 9, 0, 0, 1)])
    assert one_day is not None and over is not None
    assert one_day["single_session"] is True and over["single_session"] is False


def _write_zip(path: Path, stamps: list[tuple[int, ...]]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for index, stamp in enumerate(stamps):
            info = zipfile.ZipInfo(f"f{index}.txt", date_time=stamp)  # type: ignore[arg-type]
            archive.writestr(info, b"x")
    return path


def test_container_entry_time_reads_only_the_central_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = _write_zip(tmp_path / "a.apk", [STAMP, STAMP])
    assert container_entry_time(sample) == summarize_entry_times([STAMP, STAMP])
    assert container_entry_time(tmp_path / "missing.apk") is None
    assert container_entry_time(tmp_path) is None
    junk = tmp_path / "junk.apk"
    junk.write_bytes(b"not a zip" * 100)
    assert container_entry_time(junk) is None
    monkeypatch.setattr(container_time, "MAX_DIRECTORY_ENTRIES", 1)
    assert container_entry_time(sample) is None
    assert MAX_DIRECTORY_ENTRIES == 200_000


def test_build_epoch_needs_a_trustworthy_single_session_summary() -> None:
    summary = summarize_entry_times([STAMP])
    assert summary is not None
    assert container_build_epoch(summary) == calendar.timegm(STAMP + (0, 0, 0))
    for broken in (
        {**summary, "single_session": False}, {**summary, "latest": None},
        {**summary, "basis": "other"}, {**summary, "timezone": "utc"}, "2026-09-08", None,
    ):
        assert container_build_epoch(broken) is None


REFERENCE = to_epoch_seconds("2026-03-01")
CREATED = 1_800_000_000


def _age(container: Any = None, **kwargs: Any) -> dict[str, Any]:
    enrichment = {"rdap": {"created": CREATED}} if kwargs.pop("created", True) else {}
    return registration_age(enrichment, kwargs.pop("reference", REFERENCE), container)


def _container_at(offset: int) -> dict[str, Any]:
    summary = summarize_entry_times([time.gmtime(CREATED + offset)[:6]])
    assert summary is not None
    return summary


def test_registration_age_is_unchanged_without_container_time() -> None:
    for kwargs in ({}, {"reference": None}):
        base = _age(None, **kwargs)
        assert _age(**kwargs) == base and "container_build_time" not in base
    assert _age(None)["status"] == "known" and _age(None, reference=None)["status"] == "unknown"


def test_container_build_time_section_follows_the_same_window_rules() -> None:
    late = _age(_container_at(10 * 86400))["container_build_time"]
    assert late["seconds_registered_before"] == 864000
    assert late["short_lived_nrd"] is True and late["registered_after"] is False
    assert late["basis"] == "zip_central_directory_mtime" and late["timezone"] == "unknown"
    assert _age(_container_at(NRD_WINDOW_SECONDS + 86400))["container_build_time"]["short_lived_nrd"] is False
    early = _age(_container_at(-1))["container_build_time"]
    assert early["registered_after"] is True and early["short_lived_nrd"] is False


def test_container_time_still_reported_when_the_certificate_reference_is_missing() -> None:
    result = _age(_container_at(86400), reference=None)
    assert result["status"] == "unknown" and result["missing"] == ["cert_not_before"]
    assert result["container_build_time"]["seconds_registered_before"] == 86400
    assert "container_build_time" not in _age(_container_at(86400), created=False)
    not_single = {**_container_at(86400), "single_session": False}
    assert "container_build_time" not in _age(not_single)


def _analyze(apk_path: Path) -> dict[str, Any]:
    config = AnalysisConfig(online=False)
    ctx = load_apk(str(apk_path), config)
    try:
        return copy.deepcopy(run_pipeline(ctx, config).meta)
    finally:
        close = getattr(ctx, "close", None)
        if callable(close):
            close()


def test_pipeline_records_the_container_entry_time_once_per_sample(tmp_path: Path) -> None:
    dex_bytes, _ = _build_all_patterns_dex()
    apk_path = tmp_path / "obf_synthetic.apk"
    with zipfile.ZipFile(apk_path, "w") as archive:
        for name, data in (("AndroidManifest.xml", _minimal_axml("com.example.synthetic.obf")), ("classes.dex", dex_bytes)):
            archive.writestr(zipfile.ZipInfo(name, date_time=STAMP), data)
    first, second = _analyze(apk_path), _analyze(apk_path)
    assert first["container_entry_time"]["latest"] == "2026-09-08T08:48:38"
    assert first["container_entry_time"]["single_session"] is True
    assert first["container_entry_time"] == second["container_entry_time"]


def test_pipeline_does_not_record_it_for_a_split_container(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from fxapk.core.pipeline import _stage_degradation_flags

    sample = _write_zip(tmp_path / "bundle.xapk", [STAMP])
    for split_path, expected in (("", True), (str(sample), False)):
        ctx = SimpleNamespace(apk_path=str(sample), _split_container_path=split_path, main_dex_report={})
        state = SimpleNamespace(ctx=ctx, meta={}, platform="android")
        _stage_degradation_flags(state)  # type: ignore[arg-type]
        assert ("container_entry_time" in state.meta) is expected


def test_closure_target_carries_the_container_build_time_section() -> None:
    summary = summarize_entry_times([(2026, 1, 11, 0, 0, 0)])
    report = _report(_endpoint())
    report.meta["container_entry_time"] = summary
    closure = close_report(report, ClosureConfig(online=False), enrichers=[])
    target = next(t for t in closure["targets"] if t["value"] == DOMAIN)
    section = target["registration_age"]["container_build_time"]
    assert section["seconds_registered_before"] == 864000 and section["short_lived_nrd"] is True

    bad = _report(_endpoint())
    bad.meta["container_entry_time"] = "2026-01-11"
    closure = close_report(bad, ClosureConfig(online=False), enrichers=[])
    target = next(t for t in closure["targets"] if t["value"] == DOMAIN)
    assert "container_build_time" not in target["registration_age"]
