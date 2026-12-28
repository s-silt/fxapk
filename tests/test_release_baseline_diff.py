"""发版基线对照工具的判定逻辑。"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from tools import release_baseline_diff as gate


def _summary(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "report_found": True, "exit": 0, "analysis_status": "complete", "outbound_attempts": [],
        "endpoints": [["domain", "api.example.test"], ["ip", "198.51.100.7"]],
        "leads": [["DOMAIN", "api.example.test", "subpoena", "high"]],
        "findings": [["network", "CLEARTEXT", "MEDIUM"]],
        "analyzer_status": {"network": "ran", "crypto": "ran", "jadx": "skipped"},
    }
    base.update(changes)
    return base


def test_identical_and_additive_results_pass() -> None:
    assert gate.compare_summaries(_summary(), _summary(), {})["regressions"] == []
    more = _summary(endpoints=[["domain", "api.example.test"], ["ip", "198.51.100.7"], ["domain", "new.example.test"]])
    outcome = gate.compare_summaries(_summary(), more, {})
    assert outcome["regressions"] == []
    assert outcome["added"]["endpoints"] == [("domain", "new.example.test")]


@pytest.mark.parametrize(("changes", "token"), [
    ({"endpoints": [["domain", "api.example.test"]]}, "endpoints:removed=1"),
    ({"leads": []}, "leads:removed=1"),
    ({"findings": []}, "findings:removed=1"),
    ({"analyzer_status": {"network": "error", "crypto": "ran", "jadx": "skipped"}}, "analyzer_status_worse:network"),
    ({"analyzer_status": {"network": "skipped", "crypto": "ran", "jadx": "skipped"}}, "analyzer_status_worse:network"),
    ({"analyzer_status": {"crypto": "ran", "jadx": "skipped"}}, "analyzer_status_worse:network"),
    ({"analyzer_status": {"network": "ran", "crypto": "ran", "jadx": "error"}}, "analyzer_status_worse:jadx"),
    ({"analyzer_status": {"network": "ran", "crypto": "unheard-of", "jadx": "skipped"}}, "analyzer_status_worse:crypto"),
    ({"analysis_status": "partial"}, "analysis_status:partial"),
    ({"exit": 3}, "exit:3"),
    ({"outbound_attempts": ["socket.connect"]}, "outbound_attempts:socket.connect"),
    ({"report_found": False}, "candidate:no_report"),
])
def test_each_kind_of_loss_is_a_regression(changes: dict[str, object], token: str) -> None:
    assert token in gate.compare_summaries(_summary(), _summary(**changes), {})["regressions"]


def test_an_analyzer_that_recovers_is_not_a_regression() -> None:
    better = _summary(analyzer_status={"network": "ran", "crypto": "ran", "jadx": "ran", "extra": "error"})
    assert gate.compare_summaries(_summary(), better, {})["regressions"] == []
    was_broken = _summary(analyzer_status={"network": "error", "crypto": "ran", "jadx": "skipped"})
    still_off = _summary(analyzer_status={"network": "skipped", "crypto": "ran", "jadx": "skipped"})
    assert gate.compare_summaries(was_broken, still_off, {})["regressions"] == []


def test_status_words_are_the_ones_the_pipeline_writes() -> None:
    source = (Path(gate.__file__).resolve().parents[1] / "fxapk" / "core" / "pipeline.py").read_text(encoding="utf-8")
    written = set(re.findall(r'analyzer_status\.append\(\s*\{"name": name, "status": "(\w+)"', source))
    assert written == {"ran", "skipped", "error"} == set(gate._STATUS_RANK)


def test_a_removed_item_passes_only_when_its_id_is_registered_with_a_reason() -> None:
    candidate = _summary(endpoints=[["domain", "api.example.test"]])
    removed_id = gate.item_id("endpoints", ("ip", "198.51.100.7"))
    outcome = gate.compare_summaries(_summary(), candidate, {removed_id: "计划内去掉的示例条目"})
    assert outcome["regressions"] == []
    assert outcome["allowed_removed"]["endpoints"] == [("ip", "198.51.100.7")]
    assert gate.compare_summaries(_summary(), candidate, {"0" * 12: "别的条目"})["regressions"] == ["endpoints:removed=1"]


def test_allow_list_must_map_ids_to_non_empty_reasons(tmp_path: Path) -> None:
    path = tmp_path / "allow.json"
    path.write_text(json.dumps({"abc": "  "}), encoding="utf-8")
    with pytest.raises(ValueError):
        gate._load_allowed(path)
    path.write_text(json.dumps({"abc": "原因"}), encoding="utf-8")
    assert gate._load_allowed(path) == {"abc": "原因"}
    assert gate._load_allowed(None) == {}


def test_values_are_masked_unless_asked() -> None:
    item = ("domain", "api.example.test")
    assert "api.example.test" not in gate.describe("endpoints", item, show_values=False)
    assert "api.example.test" in gate.describe("endpoints", item, show_values=True)


def test_runner_only_analyzes_under_the_main_guard() -> None:
    tree = ast.parse(gate._RUNNER)
    top_level_calls = [
        node for node in tree.body
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and not (isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "addaudithook")
    ]
    assert top_level_calls == []
    guards = [node for node in tree.body if isinstance(node, ast.If) and "__main__" in ast.unparse(node.test)]
    assert len(guards) == 1


def test_a_stale_summary_is_never_taken_as_this_run(tmp_path: Path) -> None:
    out_dir = tmp_path / "candidate"
    out_dir.mkdir()
    (out_dir / "summary.json").write_text(json.dumps({"report_found": True, "exit": 0}), encoding="utf-8")
    runner = tmp_path / "runner.py"
    runner.write_text(gate._RUNNER, encoding="utf-8")
    with pytest.raises(RuntimeError, match="没有产出摘要"):
        gate.run_tree(gate.REPO, tmp_path / "absent.apk", out_dir, runner)


def test_a_non_empty_out_dir_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "sample.apk"
    sample.write_bytes(b"PK")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "summary.json").write_text("{}", encoding="utf-8")
    assert gate.main(["--base", "HEAD", "--sample", str(sample), "--out", str(out_dir)]) == 2
    assert "--out" in capsys.readouterr().err


def test_missing_sample_is_a_usage_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert gate.main(["--base", "HEAD", "--sample", str(tmp_path / "absent.apk")]) == 2
    assert "样本" in capsys.readouterr().err
