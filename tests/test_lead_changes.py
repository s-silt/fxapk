from __future__ import annotations

import hashlib
import json
import logging
from copy import deepcopy
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core import corpus
from fxapk.core.diff import diff_reports
from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_REVIEW


def lead(name: str, advice: str, recipient: str = "provider A", *, slot: int = 1) -> dict:
    return {
        "category": "DOMAIN", "value": f"{name}.example.test", "advice": advice,
        "subject": "holder", "where_to_request": recipient, "confidence": "HIGH",
        "source_refs": [{
            "source": "dex", "location": "classes.dex", "scope": "case_evidence",
            "provenance": {"fixture": "static"}, "locator": {"slot": slot},
        }],
    }


def report(rows: list, version: str = "1", platform: str = "android", sample: str = "a" * 64) -> dict:
    return {
        "schema_version": "1.0", "package_name": "example.synthetic", "analysis_status": "complete",
        "completeness": 1.0, "leads": deepcopy(rows), "endpoints": [], "findings": [],
        "meta": {"platform": platform, "sample_sha256": sample, "tool_version": version, "ruleset_digest": "abcd"},
    }


def pair(group: str) -> tuple[dict, dict]:
    a = lead("first", ADVICE_REVIEW)
    b = lead("second", ADVICE_INVESTIGATE)
    up = lead("first", ADVICE_INVESTIGATE)
    before, after, platform = {
        "F1": ([a], [up], "android"),
        "F2": ([b], [lead("second", ADVICE_INVESTIGATE, "provider B")], "ios"),
        "F3": ([a, b], [up, lead("second", ADVICE_REVIEW)], "windows"),
        "F4": ([a], [a, b], "web"),
        "F5": ([b], [b], "android"),
    }[group]
    sample = hashlib.sha256(group.encode()).hexdigest()
    return report(before, "1", platform, sample), report(after, "2", platform, sample)


@pytest.mark.parametrize(("group", "expected"), [
    ("F1", (0, 0, 1, 0, 1, 0, 0)),
    ("F2", (0, 0, 1, 0, 0, 0, 1)),
    ("F3", (0, 0, 2, 0, 1, 1, 0)),
    ("F4", (1, 0, 0, 1, 0, 0, 0)),
    ("F5", (0, 0, 0, 1, 0, 0, 0)),
])
def test_saved_diff_real_entry(tmp_path: Path, group: str, expected: tuple[int, ...]) -> None:
    old, new = pair(group)
    files = [tmp_path / name for name in ("old.json", "new.json")]
    for path, payload in zip(files, (old, new), strict=True):
        path.write_text(json.dumps(payload), encoding="utf-8")
    invocations = []
    for flags in ([], ["--report-details"]):
        result = CliRunner().invoke(cli.app, ["diff", *map(str, files), "--offline", *flags])
        assert result.exit_code == 0, result.output
        assert result.stderr and "first.example.test" not in result.stderr
        data = json.loads(result.stdout)
        assert ("manifest_declarations" in data) == bool(flags)
        assert data["summary"]["leads_changed"] == expected[2]
        assert data["summary"]["leads_incomparable"] == 0
        section = data["leads"]
        assert section["comparison"]["status"] == "compared_report_values"
        counts = section["counts"]
        assert tuple(counts[k] for k in (
            "added", "removed", "changed", "unchanged", "promoted", "demoted", "recipient_changed",
        )) == expected
        assert len(section["changed"]) == expected[2]
        invocations.append(section)
    assert invocations[0] == invocations[1]
    if group == "F2":
        change, = invocations[0]["changed"]
        assert change["value"] == "second.example.test"
        assert change["fields"]["where_to_request"]["old"] == "provider A"
        assert change["fields"]["where_to_request"]["new"] == "provider B"
        assert change["signals"] == ["recipient_changed"]
    assert [json.loads(f.read_bytes()) for f in files] == [old, new]


def test_duplicates_pair_by_observation_or_keep_both_sides() -> None:
    a, b = [lead("same", ADVICE_REVIEW, slot=i) for i in (1, 2)]
    c = lead("same", ADVICE_INVESTIGATE, slot=1)
    before, after = report([a, b]), report([b, c])
    copy = deepcopy((before, after))
    section = diff_reports(before, after)["leads"]
    assert (before, after) == copy
    assert section == diff_reports(report([b, a]), report([c, b]))["leads"]
    assert len(section["changed"]) == section["counts"]["unchanged"] == 1
    assert section["changed"][0]["matched_by"] == "occurrence"
    assert section["changed"][0]["signals"] == ["promoted"]
    ambiguous = diff_reports(report([a, a]), report([c, c]))["leads"]
    item, = ambiguous["incomparable"]
    assert item["reason"] == "ambiguous_identity" and item["old"] == [a, a] and item["new"] == [c, c]
    assert not any(ambiguous[k] for k in ("changed", "added", "removed"))
    assert diff_reports(report([]), report([a, b]))["summary"]["leads_added"] == 2


def test_invalid_coordinate_retains_other_observations(caplog: pytest.LogCaptureFixture) -> None:
    a, b = [lead("same", ADVICE_REVIEW, slot=i) for i in (1, 2)]
    c = lead("same", ADVICE_INVESTIGATE, slot=1)
    c["source_refs"].append({**c["source_refs"][0], "locator": {"private-slot": float("nan")}})
    with caplog.at_level(logging.DEBUG, logger="fxapk.core.lead_changes"):
        section = diff_reports(report([a, b]), report([b, c]))["leads"]
    row, = section["changed"]
    assert row["matched_by"] == "occurrence" and len(row["new"]["source_refs"]) == 2
    assert all(ref in row["new"]["source_refs"] for ref in c["source_refs"])
    assert section["counts"]["unchanged"] == 1
    messages = [r.getMessage() for r in caplog.records if r.name == "fxapk.core.lead_changes"]
    assert len(messages) == 1 and "ValueError" in messages[0]
    assert "private-slot" not in messages[0] and c["value"] not in messages[0]


def test_effective_advice_uses_only_eligible_support_and_preserves_raw_facts() -> None:
    a = lead("one", ADVICE_INVESTIGATE)
    old, new = report([a]), report([a])
    new["leads"][0]["source_refs"][0]["scope"] = "batch_reference"
    row, = diff_reports(old, new)["leads"]["changed"]
    assert row["old"]["advice"] == row["new"]["advice"] == ADVICE_INVESTIGATE
    assert row["fields"]["effective_advice"]["new"] == ADVICE_REVIEW
    assert set(row["signals"]) == {"demoted", "eligibility_lost"}
    assert row["new_effective"]["evidence_admission"]["state"] == "blocked"
    new["endpoints"] = [{"kind": "domain", "value": a["value"], "evidences": [
        {"source": "runtime-pcap", "scope": "case_evidence", "location": "local", "observed_at": 10},
    ]}]
    row, = diff_reports(old, new)["leads"]["changed"]
    assert row["new_effective"]["advice"] == ADVICE_INVESTIGATE
    assert row["new_effective"]["is_runtime_contact"] is True and row["signals"] == []
    assert "effective_source_refs" in row["fields"]
    new["endpoints"][0]["evidences"][0]["reachability"] = "unreachable"
    row, = diff_reports(old, new)["leads"]["changed"]
    assert "not_reachable" in row["new_effective"]["evidence_admission"]["reason_codes"]
    assert "eligibility_lost" in row["signals"]


def test_missing_empty_malformed_unknown_and_manual_restoration() -> None:
    a = lead("one", ADVICE_REVIEW)
    b = {**a, "evidence_to_obtain": [], "shape_uncertain": "false", "source_refs": [{"scope": "case_evidence"}]}
    new = report([b])
    new["meta"]["manual_restores"] = [
        {"category": "DOMAIN", "value": a["value"], "source": "source_tier"},
        {"category": "DOMAIN", "value": a["value"], "source": "evidence_scope"},
    ]
    row, = diff_reports(report([a]), new)["leads"]["changed"]
    fields = row["fields"]
    assert fields["evidence_to_obtain"]["old_state"] == "missing"
    assert fields["evidence_to_obtain"]["new_state"] == "empty"
    assert fields["shape_uncertain"]["new_state"] == "malformed"
    assert fields["source_refs"]["new_state"] == "unknown_source"
    assert fields["manual_restores"]["new"] == ["source_tier"]
    malformed = diff_reports({"leads": [None]}, new)["leads"]
    assert not malformed["added"] and malformed["incomparable"][0]["reason"] == "invalid_row"


def test_reordered_facts_are_stable_but_changed_observation_is_visible() -> None:
    a = lead("one", ADVICE_REVIEW)
    a["source_refs"].append(lead("one", ADVICE_REVIEW, slot=2)["source_refs"][0])
    a["evidence_to_obtain"] = ["x", "y"]
    b = deepcopy(a)
    b["source_refs"].reverse()
    b["evidence_to_obtain"].reverse()
    assert diff_reports(report([a]), report([b]))["summary"]["leads_changed"] == 0
    b["source_refs"][0]["observed_at"] = 123
    assert diff_reports(report([a]), report([b]))["summary"]["leads_changed"] == 1


def test_corpus_regress_object_changes_are_visible_without_disclosing_leads(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    labels = {}
    for group in ("F1", "F2", "F3", "F4", "F5"):
        for data in pair(group):
            labels[data["meta"]["sample_sha256"]] = group
            corpus.add_report(root, data, json.dumps(data), case_id="synthetic")
    before = {p: p.read_bytes() for p in root.rglob("*.json")}
    for reverse in (False, True):
        left, right = ("2", "1") if reverse else ("1", "2")
        args = ["corpus", "regress", "--corpus", str(root), "--from", left + "@abcd", "--to", right + "@abcd"]
        result = CliRunner().invoke(cli.app, [*args, "--json"])
        assert result.exit_code == 0, result.output
        assert "provider A" not in result.stdout and "example.test" not in result.stdout
        payload = json.loads(result.stdout)
        rows = {labels[d["sample_sha256"]]: d for d in payload["diffs"]}
        assert set(rows) == {"F1", "F2", "F3", "F4"}
        assert payload["summary"]["changed"] == 4
        assert rows["F2"]["lead_changes"]["recipient_changed"] == 1
        switch = rows["F3"]["lead_changes"]
        assert switch["promoted"] == switch["demoted"] == 1
        assert switch["added"] == switch["removed"] == 0
        assert len(switch["items"]) == 2
        assert rows["F1"]["lead_changes"]["demoted" if reverse else "promoted"] == 1
        text = CliRunner().invoke(cli.app, args)
        assert text.exit_code == 0 and "升档 1" in text.stdout and "接收方变化 1" in text.stdout
        all_rows = CliRunner().invoke(cli.app, [*args, "--all", "--json"])
        assert all_rows.exit_code == 0 and len(json.loads(all_rows.stdout)["diffs"]) == 5
    assert before == {p: p.read_bytes() for p in root.rglob("*.json")}


@pytest.mark.parametrize(("host", "path", "advice"), [
    ("upload.example.com", "assets/node_modules/demo/code.js", ADVICE_REVIEW),
    ("upload.example.com", "assets/main.json", ADVICE_INVESTIGATE),
    ("upload.example.com", None, None),
    ("upload.example.test", "assets/node_modules/demo/code.js", ADVICE_REVIEW),
    ("upload.example.test", "assets/main.json", ADVICE_REVIEW),
    ("upload.example.test", None, None),
])
def test_diff_regrades_unbound_upload_without_erasing_independent_lead(
    host: str, path: str | None, advice: str | None,
) -> None:
    from fxapk.core.regress import advice_counts

    saved = lead("upload", ADVICE_INVESTIGATE)
    saved["value"] = host
    saved["base_advice"] = ADVICE_INVESTIGATE
    refs = [{"source": "upload-config", "location": "assets/config", "scope": "case_evidence"}]
    if path:
        refs.append({"source": "resource", "location": path, "scope": "case_evidence"})
    saved["source_refs"] = refs
    independent = lead("other", ADVICE_INVESTIGATE)
    new = report([saved, independent])
    new["endpoints"] = [{"kind": "domain", "value": saved["value"], "evidences": refs}]
    new["meta"]["enrichment_skipped_offline"] = True
    original = deepcopy(new)
    section = diff_reports(report([independent]), new)["leads"]
    assert new == original
    assert section["counts"]["unchanged"] == 1
    assert section["added"][0]["advice"] == ADVICE_INVESTIGATE
    projected, = section["added_effective"]
    assert projected["advice"] == advice
    assert projected["state"] == ("projected" if path else "withdrawn")
    if host == "upload.example.com" and path:
        assert projected["base_advice"] == ADVICE_INVESTIGATE
        assert set(projected["downgrades"]) == ({"source_tier"} if "node_modules" in path else set())
    if host == "upload.example.test" and path:
        assert projected["base_advice"] == ADVICE_REVIEW
    assert all(ref["source"] != "upload-config" for ref in projected["source_refs"])
    assert section["advice_counts"][1] == advice_counts(new)
    assert section["advice_counts"][1][ADVICE_INVESTIGATE] == (2 if advice == ADVICE_INVESTIGATE else 1)


def test_observation_context_is_separate_and_mixed_duplicates_balance() -> None:
    a = lead("same", ADVICE_REVIEW)
    b = lead("same", ADVICE_INVESTIGATE, slot=2)
    c = lead("same", ADVICE_REVIEW, slot=3)
    old, new = report([a, a, b]), report([c, b])
    old["meta"]["visibility"] = {"blocked_claims": ["sample_identity"]}
    new["meta"]["visibility"] = {"blocked_claims": []}
    old["meta"]["run_id"], new["meta"]["run_id"] = "one", "two"
    section = diff_reports(old, new)["leads"]
    assert section["context"]["old"]["blocked_claims"] == ["sample_identity"]
    assert section["context"]["new"]["blocked_claims_state"] == "empty"
    assert section["context"]["old"]["run_id"] != section["context"]["new"]["run_id"]
    assert section["counts"]["unchanged"] == 1 and section["counts"]["incomparable"] == 1
    assert not section["changed"] and not section["removed"] and not section["added"]
    assert section["accounting"]["old"] == {"total": 3, "paired": 1, "unpaired": 0, "incomparable": 2}
    assert section["accounting"]["new"] == {"total": 2, "paired": 1, "unpaired": 0, "incomparable": 1}


def test_corrupt_support_cannot_hide_other_lead_changes() -> None:
    a = lead("weak", ADVICE_INVESTIGATE)
    b = lead("other", ADVICE_REVIEW)
    old, new = report([a, b]), report([a, lead("other", ADVICE_INVESTIGATE)])
    new["leads"][0]["source_refs"][0]["location"] = []
    result = diff_reports(old, new)["leads"]
    assert result["counts"]["promoted"] == 1
    assert result["incomparable"][0]["reason"] == "malformed_evidence"
    assert result["advice_counts"][1] is None


@pytest.mark.parametrize("bad_side", ["conflict", "corrupt", "missing", "unassessed"])
def test_unverified_object_changes_never_become_zero_advice(tmp_path: Path, bad_side: str) -> None:
    from fxapk.core.regress import load_and_diff

    old, new = pair("F3")
    if bad_side == "conflict":
        new["meta"]["tool_version_provenance"] = {"consistency": "conflict"}
    elif bad_side == "missing":
        del new["leads"]
    elif bad_side == "unassessed":
        for row in new["leads"]:
            del row["advice"]
    root = tmp_path / "corpus"
    for payload in (old, new):
        corpus.add_report(root, payload, json.dumps(payload), case_id="synthetic")
    if bad_side == "corrupt":
        (root / corpus.report_relpath(new)).write_text(json.dumps({**new, "leads": []}), encoding="utf-8")
    (sample,), summary = load_and_diff(root, "1@abcd", "2@abcd")
    assert summary["advice_comparable"] == 0
    assert summary["lead_changes"]["demoted"] == summary["lead_changes"]["promoted"] == 0
    assert not any("1 → 0" in note for note in sample.notes)
    if bad_side in ("corrupt", "conflict"):
        assert sample.comparison_blocked and sample.lead_changes is None
    else:
        assert sample.advice_to is None and sample.lead_changes is not None
        if bad_side == "missing":
            assert sample.lead_changes["status"] == "not_compared"
        else:
            assert sample.lead_changes["changed"] == 2
