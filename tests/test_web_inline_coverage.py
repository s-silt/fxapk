"""Inline result limits are not evidence that the whole source was processed."""

from __future__ import annotations

import json

import pytest

from fxapk.analyzers import web_evidence as web
from fxapk.core import pipeline
from fxapk.core.coverage import collect_coverage
from fxapk.core.models import AnalysisConfig
from fxapk.core.webctx import WebContext
from fxapk.report.digest import build_digest


def _block(*numbers: int) -> bytes:
    rows = [{"api": f"https://config.example.org/p{i}"} for i in numbers]
    return b'<script type="application/json">' + json.dumps(rows).encode() + b"</script>"


def _ctx(files: dict[str, bytes]) -> WebContext:
    return WebContext(AnalysisConfig(online=False), files=files)


@pytest.mark.parametrize("count", [0, 1, web.MAX_ITEMS, web.MAX_ITEMS + 1])
def test_inline_limit_counts_omitted_raw_matches(count: int) -> None:
    analyzer = web.WebInlineConfigAnalyzer()
    page = _block(*range(count))
    result = analyzer.analyze(_ctx({"web/a.html": page}))
    kept = min(count, web.MAX_ITEMS)
    assert len(result.leads) == kept
    assert result.meta.get("web_inline_config_count", 0) == kept
    if count <= web.MAX_ITEMS:
        assert "web_inline_config_items_truncated" not in result.meta
        assert not collect_coverage(result.meta)
    else:
        assert collect_coverage(result.meta) == {"web_inline_config_items_truncated": 1}
        assert result.leads[-1].value.endswith(f"/p{kept - 1}")


def test_inline_limit_precedes_deduplication_across_blocks_and_files(monkeypatch) -> None:
    monkeypatch.setattr(web, "MAX_ITEMS", 2)
    analyzer = web.WebInlineConfigAnalyzer()
    before = analyzer.analyze(_ctx({"web/a.html": _block(1, 1)}))
    limited = analyzer.analyze(_ctx({
        "web/b.html": _block(1, 3),
        "web/a.html": _block(1, 1) + _block(2),
    }))
    assert limited.meta == {"web_inline_config_count": 1, "web_inline_config_items_truncated": 3}
    assert limited.leads == before.leads
    assert limited.endpoints == before.endpoints


def test_inline_scan_failure_alone_is_not_a_zero_hit_success(monkeypatch) -> None:
    analyzer = web.WebInlineConfigAnalyzer()

    def fail(*args: object) -> None:
        raise ValueError("synthetic")

    monkeypatch.setattr(analyzer, "_scan_block", fail)
    result = analyzer.analyze(_ctx({"web/a.html": _block(1) + _block(2)}))
    assert not result.leads
    assert result.meta == {"web_inline_config_script_scan_failed": 1}
    assert collect_coverage(result.meta) == result.meta


def test_inline_gaps_survive_pipeline_without_losing_retained_results(monkeypatch) -> None:
    analyzer = web.WebInlineConfigAnalyzer()
    scan = analyzer._scan_block

    def scan_some(body: str, path: str, base_offset: int = 0):
        if path in ("web/a.html", "web/c.html"):
            raise ValueError("synthetic")
        return scan(body, path, base_offset)

    monkeypatch.setattr(analyzer, "_scan_block", scan_some)
    monkeypatch.setattr(web, "MAX_ITEMS", 1)
    monkeypatch.setattr(pipeline, "discover_analyzers", lambda: [analyzer])
    monkeypatch.setenv("FXAPK_NO_PARALLEL", "1")
    ctx = _ctx({"web/a.html": _block(0), "web/b.html": _block(1, 2), "web/c.html": _block(3)})
    report = pipeline.run(ctx, ctx.config)
    assert report.analyzer_status == [{"name": analyzer.name, "status": "ran", "reason": ""}]
    assert report.meta["web_inline_config_count"] == 1
    expected = {"web_inline_config_script_scan_failed": 2, "web_inline_config_items_truncated": 1}
    assert collect_coverage(report.meta) == expected
    assert build_digest({"meta": report.meta})["coverage"] == expected
    assert report.meta["visibility"]["sources"]["resource"]["visibility"] == "partial"
