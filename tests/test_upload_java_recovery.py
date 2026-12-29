"""A second process cannot promote the first run or hide missing method bodies."""
from copy import deepcopy

import pytest

from fxapk.core.models import Report
from fxapk.core.visibility import java_recovery_summary
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string


def _meta():
    return {
        "jadx_status": "partial",
        "jadx_receipt": {
            "complete": False,
            "status": "partial",
            "runs": [{"returncode": 1, "producer_error_count": 4}],
            "scan": {
                "files_total": 80, "files_scanned": 80,
                "decompilation_diagnostics": {"error_markers": 3, "affected_files": 6, "method_stubs": 8},
            },
            "supplement": {
                "mode": "fallback", "status": "partial", "returncode": 0,
                "target_methods": 8, "matched_methods": 5, "unresolved_methods": 3,
                "files_scanned": 7, "files_total": 85, "instruction_lines": 21,
                "read_failed": 0, "truncated_files": 0, "scan_exceptions": 0,
                "scan_limit_hit": False, "discovery_failed": False,
                "run": {
                    "returncode": 0, "status": "ok", "forced_tree_kill": False,
                    "timed_out": False, "ownership_complete": True, "termination_complete": True,
                },
            },
        },
    }


def test_partial_java_supplement_and_primary_exit_both_reach_reports():
    meta = _meta()
    before = deepcopy(meta)
    report = Report("org.example.test", meta, [], [], [], [])
    html = render_to_string(report)
    visibility = build_digest({"meta": meta})["visibility"]
    assert meta == before
    assert "首次反编译退出码为 1" in html and "剩余 3 个未核对" in html
    assert "工具报告 4 项错误" in html and "已核对 5 个的低级指令" in html
    assert visibility["java_scan"] == {"files_total": 80, "files_scanned": 80}
    recovery = visibility["java_recovery"]
    assert recovery["returncode"] == 0 and recovery["first_returncode"] == 1
    assert recovery["scope"] == "instruction_only" and recovery["status"] == "partial"


@pytest.mark.parametrize("field,bad", [
    ("status", "ok"), ("status", "<script>unclean</script>"), ("mode", "full"),
    ("matched_methods", 7), ("files_scanned", 86), ("target_methods", True),
    ("instruction_lines", 2), ("unresolved_methods", 0), ("returncode", 1),
])
def test_impossible_supplement_is_not_rendered(field, bad):
    m = _meta()
    m["jadx_receipt"]["supplement"][field] = bad
    assert java_recovery_summary(m) == {"status": "unverified"}


def test_skipped_recovery_does_not_imply_execution():
    m = _meta()
    row = m["jadx_receipt"]["supplement"]
    row.update(status="skipped", returncode=None, matched_methods=0, unresolved_methods=8,
               instruction_lines=0, files_scanned=0, files_total=0)
    del row["run"]
    info = java_recovery_summary(m)
    assert info and info["status"] == "skipped" and info["returncode"] is None
    m["jadx_receipt"]["complete"] = True
    assert java_recovery_summary(m) == {"status": "unverified"}
