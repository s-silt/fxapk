from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.test_lead_changes import pair
from tools import release_baseline_diff as gate


@pytest.mark.parametrize(("group", "losses", "reasons"), [
    ("F1", 1, ["promoted"]),
    ("F2", 0, ["recipient_changed"]),
    ("F3", 2, ["promoted"]),
    ("F4", 0, ["added_investigation"]),
    ("F5", 0, []),
])
def test_legacy_losses_and_object_review_are_independent(group: str, losses: int, reasons: list[str]) -> None:
    def summary(data: dict) -> dict:
        return {
            "report_found": True, "report": data,
            "leads": [[r["category"], r["value"], r["advice"], r["confidence"]] for r in data["leads"]],
        }

    old, new = map(summary, pair(group))
    result = gate.compare_summaries(old, new, {})
    assert len(result["removed"]["leads"]) == losses
    assert bool(result["regressions"]) is bool(losses)
    assert [why for item in result["lead_review"] for why in item["reasons"]] == reasons
    allowed = {gate.item_id("leads", row): "fixture" for row in result["removed"]["leads"]}
    excused = gate.compare_summaries(old, new, allowed)
    assert excused["regressions"] == [] and excused["lead_review"] == result["lead_review"]
    if group == "F3":
        assert excused["lead_changes"]["demoted"] == excused["lead_changes"]["promoted"] == 1


def test_frozen_reports_bind_decisions_and_preserve_static_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    sample = tmp_path / "fixture.apk"
    sample.write_bytes(b"synthetic")
    old, new = pair("F2")
    for data in (old, new):
        data["meta"]["sample_sha256"] = hashlib.sha256(sample.read_bytes()).hexdigest()
    a, b = tmp_path / "left.json", tmp_path / "right.json"
    a.write_text(json.dumps(old), encoding="utf-8")
    b.write_text(json.dumps(new), encoding="utf-8")
    decisions = tmp_path / "decisions.json"
    args = ["--base", "HEAD", "--sample", str(sample), "--report-pair", str(a), str(b)]
    monkeypatch.setattr(gate, "export_base", lambda ref, target: None)
    summary = {"report_found": True, "exit": 0, "leads": [], "report": {**old, "leads": []}}
    monkeypatch.setattr(gate, "run_tree", lambda *args: summary)
    target = tmp_path / "checks"
    assert gate.main([*args, "--out", str(target)]) == 0
    printed = capsys.readouterr().out
    assert "待复核" in printed and "provider B" not in printed and "second.example.test" not in printed
    share = (target / "lead-review.json").read_text(encoding="utf-8")
    assert "provider B" not in share and "second.example.test" not in share
    row, = json.loads(share)["items"]
    assert row["status"] == "pending"
    strict = [*args, "--strict-review"]
    assert gate.main(strict) == 4
    reviewed = [*strict, "--decisions", str(decisions)]
    assert gate.main(reviewed) == 2
    record = {"decision": "accept", "reason": "checked frozen report", "review_id": "fixture-review"}
    for bad in ({"*": record}, {row["id"]: {**record, "reason": " "}}, {row["id"]: {"decision": "accept"}}):
        decisions.write_text(json.dumps(bad), encoding="utf-8")
        assert gate.main(reviewed) == 2
    decisions.write_text(json.dumps({row["id"]: {**record, "decision": "reject"}}), encoding="utf-8")
    assert gate.main(reviewed) == 1
    decisions.write_text(json.dumps({row["id"]: record}), encoding="utf-8")
    assert gate.main(reviewed) == 0
    new["meta"]["ruleset_digest"] = "other"
    b.write_text(json.dumps(new), encoding="utf-8")
    assert gate.main(reviewed) == 4
    new["meta"]["sample_sha256"] = "0" * 64
    b.write_text(json.dumps(new), encoding="utf-8")
    assert gate.main(reviewed) == 2


def test_loss_of_support_with_unrevised_advice_needs_review() -> None:
    before, after = pair("F5")
    after["leads"][0]["source_refs"][0]["scope"] = "batch_reference"
    left, right = ({"report_found": True, "report": r} for r in (before, after))
    out = gate.compare_summaries(left, right, {})
    assert out["lead_review"][0]["reasons"] == ["weaker_evidence"]
    after["leads"][0]["advice"] = "待核"
    assert gate.compare_summaries(left, right, {})["lead_review"] == []


def test_static_review_reopens_only_the_bound_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = tmp_path / "fixture.apk"
    sample.write_bytes(b"synthetic")
    old, new = pair("F4")
    for data in (old, new):
        data["meta"]["sample_sha256"] = hashlib.sha256(sample.read_bytes()).hexdigest()

    def analyze(tree: Path, source: Path, out_dir: Path, runner: Path) -> dict:
        out_dir.mkdir(parents=True)
        report = old if out_dir.name == "base" else new
        (out_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
        (out_dir / "summary.json").write_text(json.dumps({
            "report_file": "report.json", "report_found": True, "exit": 0,
            "leads": [[r[k] for k in ("category", "value", "advice", "confidence")] for r in report["leads"]],
        }), encoding="utf-8")
        return gate._read_summary(out_dir)

    monkeypatch.setattr(gate, "export_base", lambda ref, target: None)
    monkeypatch.setattr(gate, "run_tree", analyze)
    args = ["--base", "HEAD", "--sample", str(sample), "--strict-review"]
    target = tmp_path / "snapshot"
    assert gate.main([*args, "--out", str(target)]) == 4
    digest = hashlib.sha256((target / "baseline-diff.json").read_bytes()).hexdigest()
    item, = json.loads((target / "lead-review.json").read_bytes())["items"]
    decisions = tmp_path / "decisions.json"
    decisions.write_text(json.dumps({
        item["id"]: {"decision": "accept", "review_id": "static-review", "reason": "checked exact input"},
    }), encoding="utf-8")
    check = [*args, "--decisions", str(decisions), "--recheck", str(target)]
    monkeypatch.setattr(gate, "run_tree", lambda *args: pytest.fail("must not regenerate the frozen reports"))
    assert gate.main([*check, digest]) == 0
    assert gate.main([*check, "0" * 64]) == 2
    path = target / "fixture" / "candidate" / "report.json"
    path.write_text(json.dumps({**new, "analysis_status": "partial"}), encoding="utf-8")
    assert gate.main([*check, digest]) == 2
    path.write_text(json.dumps(new), encoding="utf-8")
    summary = target / "fixture" / "candidate" / "summary.json"
    summary.write_text(json.dumps({**json.loads(summary.read_bytes()), "exit": 2}), encoding="utf-8")
    assert gate.main([*check, digest]) == 2
    summary.write_text(json.dumps({**json.loads(summary.read_bytes()), "leads": None}), encoding="utf-8")
    assert gate.main([*check, digest]) == 2
