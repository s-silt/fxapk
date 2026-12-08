"""Local review overview: presentation, never an evidence decision."""
from __future__ import annotations

import copy

from fxapk.core.provider_review import build_provider_review_plan
from fxapk.report.digest import build_digest, render_case_review_overview


def test_overview_separates_missing_from_empty_and_from_truncated() -> None:
    digest = build_digest({})
    missing = render_case_review_overview(digest)
    assert "证据闭环：未知或未记录" in missing
    assert "输入可见性：未知或未记录" in missing
    assert "服务商核验清单：未知或未记录" in missing

    empty = render_case_review_overview(digest, build_provider_review_plan([]))
    assert "本清单未列出目标，不代表没有目标" in empty

    limited = build_provider_review_plan([{"kind": "domain"}, {"kind": "ip"}], max_targets=1)
    truncated = render_case_review_overview(digest, limited)
    assert "1 个已列目标待核（已截断，非全部目标）" in truncated


def test_overview_does_not_echo_arbitrary_or_raw_input() -> None:
    digest = {
        "closure": {"status": "complete", "checks": [{"note": "CASE_SENTINEL"}]},
        "visibility": {"available": True, "blocked_claims": [{"claim": "VIS_SENTINEL"}]},
        "leads": [{"value": "LEAD_SENTINEL"}],
    }
    plan = build_provider_review_plan(
        [{"kind": "domain", "value": "TARGET_SENTINEL"}],
        evidence_values="raw",
    )
    plan["operator_identity_asserted"] = True
    before = copy.deepcopy((digest, plan))
    overview = render_case_review_overview(digest, plan)
    assert "报告标记为完整，仍需回查原始证据" in overview
    assert "不能据未发现判定不存在" in overview
    assert "1 个已列目标待核" in overview
    assert "未核对来源是否一致；不确认服务商或运营者身份" in overview
    assert "SENTINEL" not in overview
    assert (digest, plan) == before


def test_overview_fails_closed_on_invalid_counts_and_rows() -> None:
    plan = build_provider_review_plan([{"kind": "domain"}])
    for updates in (
        {"selected_target_count": True},
        {"selected_target_count": 900},
        {"selected_target_count": 0},
        {"targets": [None]},
        {"truncated": "false"},
        {"schema_version": "unrecognized"},
        {"status": "verified"},
    ):
        view = render_case_review_overview({}, plan | updates)
        assert "服务商核验清单：未知或未记录" in view
