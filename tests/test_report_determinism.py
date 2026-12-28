"""同一 APK 两次分析的报告除时间戳外逐字相同：耗时只记日志，不进 report.json。"""

from __future__ import annotations

import copy
import zipfile
from pathlib import Path
from typing import Any

from fxapk.core.apk import load_apk
from fxapk.core.models import AnalysisConfig
from fxapk.core.pipeline import run as run_pipeline
from fxapk.report.json import to_dict
from tests.test_dex_string_deobf import _build_all_patterns_dex, _minimal_axml


def _analyze(apk_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    config = AnalysisConfig(online=False)
    ctx = load_apk(str(apk_path), config)
    try:
        report = run_pipeline(ctx, config)
        return to_dict(report), copy.deepcopy(ctx.dex_decode_report)
    finally:
        close = getattr(ctx, "close", None)
        if callable(close):
            close()


def _without_timestamps(payload: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(payload)
    meta = out.get("meta", {})
    meta.pop("analysis_started_at", None)
    manifest = meta.get("evidence_manifest")
    if isinstance(manifest, dict):
        manifest.pop("analyzed_at", None)
    return out


def test_two_analyses_of_the_same_apk_differ_only_in_timestamps(tmp_path: Path) -> None:
    dex_bytes, _ = _build_all_patterns_dex()
    apk_path = tmp_path / "obf_synthetic.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.synthetic.obf"))
        zf.writestr("classes.dex", dex_bytes)

    first, first_report = _analyze(apk_path)
    second, second_report = _analyze(apk_path)

    for payload in (first, second):
        visibility = payload["meta"]["dex_decode_visibility"]
        assert "deobf_elapsed_ms" not in visibility
        assert visibility["deobf_recovered_count"] > 0
        assert "deobf_coverage_gaps" in visibility
    for report in (first_report, second_report):
        assert isinstance(report["deobf_elapsed_ms"], (int, float))
    assert _without_timestamps(first) == _without_timestamps(second)
