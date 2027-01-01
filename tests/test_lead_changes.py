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


@pytest.mark.parametrize("fault,lost", [
    ("one_way", {"bidirectional"}),
    ("uid", {"contacted", "bidirectional"}),
    ("round", {"contacted", "bidirectional"}),
    ("withdrawn", {"contacted", "bidirectional"}),
    ("time", {"contacted", "bidirectional"}),
    ("binding", {"consumed"}),
    ("unbound", {"consumed"}),
    ("request", {"draft_eligible"}),
])
def test_report_facts_are_compared_even_with_unchanged_advice(tmp_path: Path, fault: str, lost: set[str]) -> None:
    from fxapk.report.letters import build_letters
    from tests.test_runtime_links import captured
    from tools.release_lead_review import compare

    before = captured(tmp_path)
    after = deepcopy(before)
    obs, = after["meta"]["runtime_observations"]
    flow, = obs["runtime"]["review_flows"]
    enrichment = after["endpoints"][0]["enrichment"]
    if fault == "one_way":
        flow["in_payload"] = False
    elif fault == "uid":
        flow["uid"] += 1
    elif fault == "round":
        obs["capture_ref"] = "capture:" + "f" * 64
    elif fault == "withdrawn":
        after["meta"]["runtime_observations"] = []
    elif fault == "time":
        flow["last_ts"] = flow["first_ts"] + 1
    elif fault == "binding":
        enrichment.pop("config_runtime_bindings")
    elif fault == "unbound":
        enrichment["config_runtime_bindings"][0]["correlations"][0]["binding"] = "0" * 64
    else:
        after["leads"][0]["evidence_to_obtain"] = []
    after["meta"]["lead_review"] = {"items": [{"claims": {"bidirectional": True}}]}
    frozen = deepcopy((before, after))
    delta = diff_reports(before, after)["leads"]
    assert delta["counts"]["changed"] == delta["counts"]["review_weakened"] == 1
    assert delta["counts"]["demoted"] == delta["counts"]["promoted"] == 0
    row, = delta["changed"]
    assert row["old"]["advice"] == row["new"]["advice"] == ADVICE_INVESTIGATE
    assert row["old_effective"]["advice"] == row["new_effective"]["advice"] == ADVICE_INVESTIGATE
    assert {key for key in row["fields"] if key.startswith("review_")} == {"review_" + key for key in lost}
    for key in lost:
        change = row["fields"]["review_" + key]
        assert change["old"] is True and change["new"] is False and change["weakened"]
        assert change["old_basis"] and change["new_basis"]
        assert not change["old_reasons"] and change["new_reasons"]
        assert "operator_unverified" not in change["new_reasons"] and "method_missing" not in change["new_reasons"]
        if fault == "one_way":
            assert "in_payload=True" in change["old_basis"] and "in_payload=False" in change["new_basis"]
            assert change["new_reasons"] == ["bidirectional_missing"]
    reverse = diff_reports(after, before)["leads"]
    assert reverse["counts"]["review_changed"] == 1 and reverse["counts"]["review_weakened"] == 0
    assert all(reverse["changed"][0]["fields"]["review_" + key]["new"] is True for key in lost)
    pending, = compare({"report": before}, {"report": after})["lead_review"]
    assert pending["reasons"] == ["weaker_evidence"]
    assert not compare({"report": after}, {"report": before})["lead_review"]
    assert len(build_letters(before)) == 1 and len(build_letters(after)) == (0 if fault == "request" else 1)
    assert (before, after) == frozen


@pytest.mark.parametrize("kind,claim", [("call", "bridge_called"), ("register", "bridge_registered")])
def test_bridge_review_compares_the_bound_event_only(kind: str, claim: str) -> None:
    from tests.test_runtime_links import bridge
    from tools.release_lead_review import compare

    before = bridge(kind)
    after = deepcopy(before)
    after["meta"]["capture_rounds"][0]["target_uid"] += 1
    row, = compare({"report": before}, {"report": after})["lead_review"]
    assert row["reasons"] == ["weaker_evidence"] and set(row["fields"]) == {"review_" + claim}
    change = row["fields"]["review_" + claim]
    assert change["old"] is True and change["new"] is False
    assert "capture:" in change["old_basis"] and "leads.source_refs" in change["new_basis"]
    assert "bridge_scope_mismatch" in change["new_reasons"]


def test_method_review_tracks_receipt_loss_independently_of_advice(tmp_path: Path) -> None:
    from tests.test_lead_review import imported
    from tools.release_lead_review import compare

    before = imported(tmp_path)
    after = deepcopy(before)
    after["meta"]["dex_query"]["receipts"] = []
    row, = compare({"report": before}, {"report": after})["lead_review"]
    fact = row["fields"]["review_reference"]
    assert fact["old"] == "exact" and fact["new"] == "missing"
    assert "hasValue" in fact["old_basis"] and "meta.dex_query.receipts" in fact["new_basis"]
    assert "receipt_mismatch" in fact["new_reasons"]
    assert row["reasons"] == ["weaker_evidence"]


def test_comparison_ignores_stale_summaries_and_display_order_without_losing_late_changes(tmp_path: Path) -> None:
    from tests.test_runtime_links import captured

    old = captured(tmp_path)
    static, runtime = old["leads"][0]["source_refs"]
    old["leads"][0]["source_refs"] = [static] * 131 + [runtime]
    new = deepcopy(old)
    new["leads"][0]["source_refs"].reverse()
    new["meta"]["lead_review"] = {"items": [{"claims": {"bidirectional": False}}]}
    assert diff_reports(old, new)["leads"]["counts"]["unchanged"] == 1
    extra = [lead(f"other{i}", ADVICE_REVIEW) for i in range(4096)]
    old["leads"][:0] = extra
    new["leads"][:0] = deepcopy(extra)
    new["meta"]["runtime_observations"][0]["runtime"]["review_flows"][0]["out_payload"] = False
    result = diff_reports(old, new)["leads"]
    assert result["counts"]["unchanged"] == 4096 and result["counts"]["review_weakened"] == 1
    row, = result["changed"]
    assert row["value"] == "api.example.test" and set(row["fields"]) == {"review_bidirectional"}


def test_one_way_diff_reaches_cli_report_and_private_corpus_summary(tmp_path: Path) -> None:
    from tests.test_runtime_links import captured

    old = captured(tmp_path)
    old["meta"].update(tool_version="1", ruleset_digest="abcd")
    new = deepcopy(old)
    new["meta"]["tool_version"] = "2"
    new["meta"]["runtime_observations"][0]["runtime"]["review_flows"][0]["in_payload"] = False
    paths = [tmp_path / name for name in ("before.json", "after.json")]
    root = tmp_path / "corpus"
    for data, path in zip([old, new], paths, strict=True):
        raw = json.dumps(data)
        path.write_text(raw, encoding="utf-8")
        corpus.add_report(root, data, raw, case_id="synthetic")

    def run(*args: str | Path) -> str:
        result = CliRunner().invoke(cli.app, list(map(str, args)))
        assert result.exit_code == 0, (result.output, result.exception)
        return result.stdout

    for flags in ([], ["--report-details"]):
        delta = json.loads(run("diff", *paths, "--offline", *flags))
        assert delta["summary"]["leads_changed"] == 1
        item, = delta["leads"]["changed"]
        assert set(item["fields"]) == {"review_bidirectional"}
    for fmt in ("json", "html"):
        dest = tmp_path / ("review." + fmt)
        run("report-review", paths[1], "--compare", paths[0], "--format", fmt, "--out", dest)
        if fmt == "json":
            row, = json.loads(dest.read_bytes())["items"]
            assert row["claims"]["contacted"] and row["claims"]["draft_eligible"]
            assert row["previous"]["facts"]["bidirectional"]["old"] is True
            assert row["previous"]["facts"]["bidirectional"]["new"] is False
        else:
            page = dest.read_text(encoding="utf-8")
            assert "复核依据减弱" in page and "同连接双向业务" in page
            assert "已核实 → 未获支持" in page and "缺同连接双向依据" in page
            assert old["meta"]["runtime_observations"][0]["capture_ref"] in page
    args = ["corpus", "regress", "--corpus", root, "--from", "1@abcd", "--to", "2@abcd"]
    text = run(*args)
    report_json = run(*args, "--json")
    assert all(v not in text + report_json for v in ("example.test", "测试网络服务商", "capture:", "::pcap"))
    assert "复核依据减弱 1" in text
    payload = json.loads(report_json)
    assert payload["summary"]["lead_changes"]["review_weakened"] == 1
    sample, = payload["diffs"]
    assert sample["lead_changes"]["items"][0]["fields"] == ["review_bidirectional"]
    assert sample["lead_changes"]["items"][0]["facts"]["bidirectional"] == {
        "old": True, "new": False, "old_state": "recorded", "new_state": "recorded",
    }
    assert [json.loads(p.read_bytes()) for p in paths] == [old, new]


def test_review_pairs_same_key_by_observation_and_separates_roles(tmp_path: Path) -> None:
    from fxapk.core.report_io import report_from_dict
    from fxapk.report.html import render_to_string
    from fxapk.report.review import build_review
    from tests.test_runtime_links import captured

    before = captured(tmp_path)
    first, = before["leads"]
    first.update(recipient_role="<provider>", subject_role="operator")
    before["leads"].append(lead("api", ADVICE_REVIEW, slot=2))
    after = deepcopy(before)
    after["leads"].reverse()
    after["leads"][1]["recipient_role"] = "host"
    after["meta"]["runtime_observations"][0]["runtime"]["review_flows"][0]["in_payload"] = False
    review = build_review(after, before)
    changed, same = review["items"]
    assert same["change"] == ["unchanged"] and changed["previous"]["matched_by"] == "occurrence"
    facts = changed["previous"]["facts"]
    assert set(facts) == {"bidirectional", "recipient_role"}
    assert facts["recipient_role"]["old"] == "<provider>" and facts["recipient_role"]["new"] == "host"
    assert "recipient_changed" in changed["change"] and "review_weakened" in changed["change"]
    page = render_to_string(report_from_dict(after), review=review)
    assert "&lt;provider&gt; → host" in page and "<provider>" not in page
    assert "原始建议" in page and "有效建议" in page


def test_role_only_change_survives_typed_round_trip_and_html() -> None:
    from fxapk.core.diff import diff_leads
    from fxapk.core.report_io import report_from_dict
    from fxapk.report.html import render_to_string
    from fxapk.report.json import to_dict
    from fxapk.report.review import build_review

    row = dict(lead("same", ADVICE_INVESTIGATE), role="service", recipient_role="<registrar>")
    old, new = report([row]), report([{**row, "recipient_role": "hosting"}])
    left, right = [to_dict(report_from_dict(r)) for r in (old, new)]
    delta = diff_leads(left, right)
    assert delta["counts"]["recipient_changed"] == delta["counts"]["changed"] == 1
    assert delta["changed"][0]["fields"] == diff_leads(old, new)["changed"][0]["fields"]
    review = build_review(right, left)
    assert review["items"][0]["role"] == "hosting"
    assert right["leads"][0]["role"] == "service" and "subject_role" not in right["leads"][0]
    page = render_to_string(report_from_dict(right), review=review)
    assert "&lt;registrar&gt; → hosting" in page and "<registrar>" not in page


def test_unfinished_review_is_distinct_from_missing_or_supported(tmp_path: Path) -> None:
    from fxapk.report.review import build_review
    from tests.test_runtime_links import captured
    from tools.release_lead_review import compare

    proof = captured(tmp_path)
    one_way = deepcopy(proof)
    one_way["meta"]["runtime_observations"][0]["runtime"]["review_flows"][0]["in_payload"] = False
    incomplete = deepcopy(one_way)
    incomplete["meta"]["runtime_observations"][0]["runtime"]["review_flows_omitted"] = 1
    for old, supported in [(proof, True), (one_way, False)]:
        row, = build_review(incomplete, old)["items"]
        fact = row["previous"]["facts"]["bidirectional"]
        assert fact["old"] is supported and fact["new"] is False
        assert fact["new_state"] == "incomplete" and fact["new_text"] == "复核未完成"
        assert "flow_limit" in fact["new_reasons"] and "bidirectional_missing" not in fact["new_reasons"]
        assert bool(compare({"report": old}, {"report": incomplete})["lead_review"]) is supported
    unrelated = deepcopy(one_way)
    unrelated["meta"]["runtime_observation_overflow"] = {"affected_targets": [["domain", "other.example.test"]]}
    assert diff_reports(one_way, unrelated)["leads"]["counts"]["unchanged"] == 1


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
