from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fxapk import cli
from fxapk.core.lead_review import review_leads
from fxapk.core.report_io import report_from_dict
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string
from fxapk.report.json import to_dict
from fxapk.report.letters import build_letters
from tests.test_lead_changes import pair
from tests.test_runtime_links import captured


def _assert_exits(data: dict, expected: bool) -> None:
    from fxapk_mcp.report_views import project_evidence_slice

    restored = report_from_dict(data)
    plain = to_dict(restored)
    view = plain["meta"]["lead_review"]
    row = view["items"][0]
    assert row["claims"]["bidirectional"] is expected
    assert build_digest(plain)["lead_review"]["items"][0] == row
    page = render_to_string(restored)
    assert 'id="evidence-review"' in page
    assert 'data-review-id="' + row["id"] + '"' in page
    assert ('data-bidirectional="yes"' in page) is expected
    letter, = build_letters(plain)
    assert letter["lead_review"] == row
    assert row["id"][:12] in letter["body_md"]
    eid = plain["leads"][0]["source_refs"][0]["evidence_id"]
    result = project_evidence_slice(plain, evidence_id=eid)
    assert result["lead_review"][0] == row
    assert "example.test" not in str(result) and "测试网络服务商" not in str(result)


@pytest.mark.parametrize("case,valid", [
    ("conflict", False), ("legacy", False), ("overflow", False), ("unrelated", True), ("independent", True),
])
def test_rejected_observations_do_not_resurface_in_review_or_letters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, valid: bool,
) -> None:
    from fxapk.core.diff import diff_reports

    monkeypatch.syspath_prepend(str(Path("plugins/fxapk-mcp/src").resolve()))
    before = captured(tmp_path)
    after = deepcopy(before)
    meta = after["meta"]
    obs, = meta["runtime_observations"]
    ep, = after["endpoints"]
    if case == "legacy":
        meta["runtime_observations_truncated"] = True
    elif case in ("overflow", "unrelated"):
        target = ep["value"] if case == "overflow" else "other.example.test"
        meta["runtime_observation_overflow"] = {"affected_targets": [[ep["kind"], target]]}
    else:
        cap = obs["capture_ref"]
        if case == "independent":
            cap = "capture:" + "d" * 64
            meta["runtime_observations"].insert(0, {**obs, "capture_ref": cap})
        ep["enrichment"]["runtime_observation_conflicts"] = [cap]
    _assert_exits(after, valid)
    row, = review_leads(after)["items"]
    assert row["claims"]["consumed"] and row["claims"]["draft_eligible"]
    assert row["claims"]["contacted"] is valid
    delta = diff_reports(before, after)["leads"]
    assert delta["counts"]["unchanged"] == int(valid)
    if not valid:
        change, = delta["changed"]
        assert set(change["fields"]) == {"review_contacted", "review_bidirectional"}
        reason = "observation_conflict" if case == "conflict" else "observation_unconfirmed"
        assert reason in change["fields"]["review_contacted"]["new_reasons"]


def test_every_exit_recomputes_facts_without_weakening_independent_letter(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.syspath_prepend(str(Path("plugins/fxapk-mcp/src").resolve()))
    data = captured(tmp_path)
    _assert_exits(data, True)
    stored = to_dict(report_from_dict(data))
    stored["leads"][0]["source_refs"].pop()
    _assert_exits(stored, False)
    stored["leads"][0]["source_refs"][0]["scope"] = "batch_reference"
    assert not build_letters(stored)
    row = review_leads(stored)["items"][0]
    assert not row["claims"]["draft_eligible"] and row["sources"][0]["state"] == "reference_only"


def test_blocks_ambiguous_recipient_keeps_independent_direction_and_warnings(tmp_path: Path) -> None:
    data = captured(tmp_path)
    lead = data["leads"][0]
    lead.update(category="IP", shape_uncertain=True, sni_masquerade=["borrowed.example.test"])
    lead["where_to_request"] = ""
    assert not build_letters(data)
    lead["where_to_request"] = "测试网络服务商"
    letter, = build_letters(data)
    assert letter["shape_uncertain"] and letter["sni_masquerade"] == ["borrowed.example.test"]
    assert "borrowed.example.test" in letter["body_md"].replace("\\.", ".")
    assert "切勿向被冒用" in letter["body_md"]
    lead.update(category="DOMAIN", value="borrowed.example.test")
    assert not build_letters(data)


@pytest.mark.parametrize("case,signal", [
    ("F1", "promoted"), ("F2", "recipient_changed"), ("F3", "demoted"), ("F4", "added"), ("F5", "unchanged"),
])
def test_compare_cli_is_explicit_replayable_and_preserves_baseline(tmp_path: Path, case: str, signal: str) -> None:
    before, after = pair(case)
    runner = CliRunner()
    a, b = tmp_path / "old.json", tmp_path / "new.json"
    a.write_text(json.dumps(before), encoding="utf-8")
    b.write_text(json.dumps(after), encoding="utf-8")
    dest = tmp_path / "review.html"
    args = ["report-review", str(b), "--compare", str(a), "--out", str(dest)]
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, (result.output, result.exception)
    page = dest.read_text(encoding="utf-8")
    assert f'data-change="{signal}' in page or f' {signal}' in page
    assert 'id="overview"' in page and 'id="toc"' in page and 'id="review-clear"' in page
    raw = tmp_path / "review.json"
    result = runner.invoke(cli.app, [*args[:-1], str(raw), "--format", "json"])
    assert result.exit_code == 0, (result.output, result.exception)
    doc = json.loads(raw.read_bytes())
    assert doc["comparison"]["counts"][signal] > 0
    assert runner.invoke(cli.app, args).exit_code != 0
    assert dest.read_text(encoding="utf-8") == page
    solo = tmp_path / "solo.html"
    assert runner.invoke(cli.app, ["report-review", str(b), "--out", str(solo)]).exit_code == 0
    assert 'data-change="single"' in solo.read_text(encoding="utf-8")
    assert json.loads(a.read_bytes()) == before and json.loads(b.read_bytes()) == after


def test_changed_skip_keeps_its_own_comparison_without_a_dangling_origin(tmp_path: Path) -> None:
    from html import unescape

    from tests.test_lead_changes import lead, report

    a = dict(lead("changed", "建议调证", "旧服务商"), evidence_to_obtain=["开户记录"])
    b = lead("ordinary", "无需调证", "未变服务商")
    c = lead("visible", "待核")
    new = {**a, "advice": "无需调证", "where_to_request": "新服务商<测试>"}
    data = report([new, b, c])
    before, after = tmp_path / "old.json", tmp_path / "current.json"
    before.write_text(json.dumps(report([a, b, c])), encoding="utf-8")
    after.write_text(json.dumps(data), encoding="utf-8")
    original = before.read_bytes(), after.read_bytes()
    for fmt in ("json", "html"):
        out = tmp_path / f"comparison.{fmt}"
        result = CliRunner().invoke(cli.app, [
            "report-review", str(after), "--compare", str(before), "--format", fmt, "--out", str(out),
        ])
        assert result.exit_code == 0, result.output
    view = json.loads((tmp_path / "comparison.json").read_bytes())
    counts = view["comparison"]["counts"]
    assert counts["demoted"] == counts["recipient_changed"] == counts["changed"] == 1
    changed, = [r for r in view["items"] if "demoted" in r["change"]]
    assert not changed["claims"]["draft_eligible"] and "recipient_changed" in changed["change"]
    page = (tmp_path / "comparison.html").read_text(encoding="utf-8")
    assert page.count('class="review-row"') == 2
    card = page.split(f'data-review-id="{changed["id"]}"', 1)[1].split("</details>", 1)[0]
    assert all(word in unescape(card) for word in (
        "旧服务商", "新服务商<测试>", "建议调证 → 无需调证", a["value"], "未达到起草条件", "classes.dex",
    ))
    assert "新服务商<测试>" not in page and "新服务商&lt;测试&gt;" in card
    assert 'href="#lead-1"' not in card and 'id="lead-1"' not in page
    assert 'href="#lead-3"' in page and 'id="lead-3"' in page
    ordinary, = [r for r in view["items"] if r["value"] == c["value"]]
    assert f'id="review-{ordinary["id"]}-1"' in page
    assert f'id="review-{changed["id"]}-change-1"' in page
    assert "未变服务商" not in page and "另有 1 条无需调证" in page
    single = render_to_string(report_from_dict(data))
    assert "新服务商" not in single and new["value"] not in single and not build_letters(data)
    assert original == (before.read_bytes(), after.read_bytes())


@pytest.mark.parametrize("positive_first", [False, True])
def test_review_budget_prioritizes_real_drafts_and_keeps_original_position(positive_first: bool) -> None:
    from fxapk.core.lead_review import MAX_LEADS
    from fxapk.report.review import build_review
    from tests.test_lead_changes import lead, report

    assert MAX_LEADS == 4096
    rows = [lead(f"low{i}", "待核") for i in range(MAX_LEADS)]
    rows[0].update(advice="建议调证", evidence_to_obtain=["未准入"])
    rows[0]["source_refs"][0]["scope"] = "batch_reference"
    pos = 1 if positive_first else 4097
    rows.insert(pos - 1, dict(lead("only", "建议调证", "唯一服务商"), evidence_to_obtain=["注册记录"]))
    data = report(rows)
    view = build_review(data)
    assert len(view["items"]) == 4096 and view["omitted"] == 1
    eligible, = [r for r in view["items"] if r["claims"]["draft_eligible"]]
    assert eligible["recipient"] == "唯一服务商" and eligible["position"] == pos
    assert view["coverage"]["draft_eligible"] == 1 and view["coverage"]["total"] == 4097
    assert view["coverage"]["batches"] == 2 and view["coverage"]["batch"] == 1
    draft, = build_letters(data)
    assert draft["recipient"] == "唯一服务商"
    assert [r["value"] for r in build_digest(data)["leads"] if r["advice"] == "建议调证"] == [eligible["value"]]


def test_review_batches_cover_current_and_removed_without_rebinding(tmp_path: Path, monkeypatch) -> None:
    from fxapk.core import lead_review
    from tests.test_lead_changes import lead, report

    monkeypatch.setattr(lead_review, "MAX_LEADS", 2)
    keep = [lead(f"steady{i}", "待核") for i in range(3)]
    lost = [lead(f"old{i}", "无需调证") for i in range(5)]
    older = [dict(lead(f"changed{i}", "建议调证"), evidence_to_obtain=["日志"]) for i in range(3)]
    current = [{**r, "where_to_request": f"新受文方{i}"} for i, r in enumerate(older)]
    before = tmp_path / "old.json"
    after = tmp_path / "current.json"
    before.write_text(json.dumps(report(keep + older + lost)), encoding="utf-8")
    after.write_text(json.dumps(report(keep + current)), encoding="utf-8")
    args = ["report-review", str(after), "--compare", str(before)]
    seen = []
    for batch in (1, 2, 3):
        out = tmp_path / f"{batch}.json"
        result = CliRunner().invoke(cli.app, [*args, "--batch", str(batch), "--format", "json", "--out", str(out)])
        assert result.exit_code == 0, result.output
        view = json.loads(out.read_bytes())
        coverage = view["coverage"]
        assert coverage["batch"] == batch and coverage["batches"] == 3 and coverage["total"] == 6
        assert coverage["draft_eligible"] == 3 and view["omitted"] == 4
        present = [r for r in view["items"] if not r.get("historical")]
        history = [r for r in view["items"] if r.get("historical")]
        assert len(present) == 2 and len(history) == (2 if batch < 3 else 1)
        assert view["comparison"]["counts"]["recipient_changed"] == 3
        assert view["comparison"]["removed_omitted"] == 5 - len(history)
        for item in present:
            assert item["value"] == (keep + current)[item["position"] - 1]["value"]
        if batch == 1:
            assert all("recipient_changed" in r["change"] for r in present)
        assert all(r["change"] == ["removed"] for r in history)
        assert all(r["value"] == (keep + older + lost)[r["previous_position"] - 1]["value"] for r in history)
        seen.extend(r["value"] for r in view["items"])
        html = tmp_path / f"{batch}.html"
        result = CliRunner().invoke(cli.app, [*args, "--batch", str(batch), "--out", str(html)])
        assert result.exit_code == 0, result.output
        page = html.read_text(encoding="utf-8")
        assert f"第 {batch} / 3 批" in page and "--batch" in page and "3 条可起草" in page
        assert f"本批未展开当前 4 条、仅旧版 {5 - len(history)} 条" in page
        assert page.count('class="review-row"') == len(view["items"])
        assert all(r["value"] in page for r in history)
        assert all(f'href="#lead-{r["position"]}"' in page for r in present)
    assert sorted(seen) == sorted(r["value"] for r in keep + current + lost)
    for invalid in ("0", "4"):
        out = tmp_path / f"invalid-{invalid}.json"
        result = CliRunner().invoke(cli.app, [*args, "--batch", invalid, "--format", "json", "--out", str(out)])
        assert result.exit_code != 0 and not out.exists()


def test_added_queue_does_not_displace_the_only_eligible_lead_or_a_changed_skip(monkeypatch) -> None:
    from fxapk.core import lead_review
    from fxapk.report.review import build_review
    from tests.test_lead_changes import lead, report

    monkeypatch.setattr(lead_review, "MAX_LEADS", 2)
    saved = dict(lead("keep", "建议调证"), evidence_to_obtain=["开户资料"])
    demoted = dict(lead("drop", "建议调证", "甲"), evidence_to_obtain=["日志"])
    old = report([saved, demoted])
    queued = [lead("new1", "待核"), lead("new2", "待核")]
    queued.extend([saved, {**demoted, "advice": "无需调证", "where_to_request": "乙"}])
    data = report(queued)
    first, second = [build_review(data, old, batch=n) for n in (1, 2)]
    assert first["coverage"]["draft_eligible"] == first["coverage"]["draft_eligible_in_batch"] == 1
    assert first["comparison"]["in_batch"]["demoted"] == first["comparison"]["in_batch"]["recipient_changed"] == 1
    assert {item["position"] for item in first["items"]} == {3, 4}
    assert {item["position"] for item in second["items"]} == {1, 2}
    assert second["coverage"]["draft_eligible"] == 1 and second["coverage"]["draft_eligible_in_batch"] == 0
    assert all(item["change"] == ["added"] for item in second["items"])


def test_withdrawn_change_points_to_offline_diff_without_reviving_the_lead(tmp_path: Path) -> None:
    from fxapk.report.ioc import leads_to_ioc_rows
    from fxapk.report.review import build_review
    from tests.test_upload_projection import _saved_upload_report

    before = _saved_upload_report("valid", None)
    after = deepcopy(before)
    after["meta"].pop("upload_config")
    review = build_review(after, before)
    compare = review["comparison"]
    assert compare["counts"]["changed"] == compare["counts"]["eligibility_lost"] == 1
    assert compare["withdrawn"] == {"total": 1, "locations": ["leads.changed[0]"]}
    assert not review["items"] and review["coverage"]["draft_eligible"] == 0
    assert len(build_letters(before)) == 1 and not build_letters(after)
    assert not leads_to_ioc_rows(after, only_investigate=True)
    page = render_to_string(report_from_dict(after), review=review)
    assert "leads.changed[0]" in page and "fxapk diff 旧版.json 当前.json --offline" in page
    assert 'class="review-row"' not in page and "已撤回" in page
    a, b = tmp_path / "旧版.json", tmp_path / "当前.json"
    for path, data in ((a, before), (b, after)):
        path.write_text(json.dumps(data), encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["diff", str(a), str(b), "--offline"])
    assert result.exit_code == 0, result.output
    event, = json.loads(result.stdout)["leads"]["changed"]
    assert event["new_effective"]["state"] == "withdrawn" and event["signals"] == ["eligibility_lost"]
    assert event["value"] == before["leads"][0]["value"]


def test_ambiguous_bookmarks_keep_both_cards_for_source_review() -> None:
    from fxapk.report.review import build_review
    from tests.test_lead_changes import lead, report

    a = lead("same", "待核", "甲")
    data = report([a, {**a, "where_to_request": "乙"}, lead("other", "待核", "丙")])
    view = build_review(data)
    page = render_to_string(report_from_dict(data), review=view)
    cards = page.split('<details class="review-row" open ')[1:]
    assert len(cards) == 3 and page.count(" data-ambiguous") == 2
    for card in cards:
        header, body = card.split("><summary>", 1)
        assert (" data-ambiguous" in header) == ("<bdi>丙</bdi>" not in body.split("</summary>", 1)[0])
    assert "书签无法唯一定位" in page


def test_duplicate_source_and_overflow_visible(tmp_path: Path) -> None:
    data = captured(tmp_path)
    before = review_leads(data, package_id="p")["items"][0]
    refs = data["leads"][0]["source_refs"]
    refs.extend(deepcopy(refs[0]) for _ in range(130))
    row = review_leads(data, package_id="p")["items"][0]
    assert row["source_groups"] == before["source_groups"] and row["sources_omitted"] == 4
    assert row["sources"][0]["candidate_id"].startswith("p1:")
    assert row["claims"]["bidirectional"] and "reference_limit" in row["gaps"]


@pytest.mark.parametrize("count,position", [(128, 128), (129, 1), (129, 129), (132, 2), (132, 132)])
def test_runtime_reference_order_preserves_facts_and_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int, position: int,
) -> None:
    monkeypatch.syspath_prepend(str(Path("plugins/fxapk-mcp/src").resolve()))
    from fxapk_mcp.report_views import project_evidence_slice

    data = captured(tmp_path)
    baseline, = review_leads(data, package_id="p")["items"]
    static, runtime = data["leads"][0]["source_refs"]
    refs = [static] * (count - 1)
    refs.insert(position - 1, runtime)
    data["leads"][0]["source_refs"] = refs
    original = deepcopy(data)
    row, = review_leads(data, package_id="p")["items"]
    assert row["claims"] == baseline["claims"] and row["claims"]["bidirectional"]
    assert row["observations"] == baseline["observations"] and row["conflicts"] == baseline["conflicts"]
    assert row["source_groups"] == 2 and row["source_count"] == count and row["sources_omitted"] == count - 128
    assert row["gaps"] == sorted(baseline["gaps"] + (["reference_limit"] if count > 128 else []))
    assert row["sources"] == [baseline["sources"][int(r is runtime)] for r in refs[:128]]
    _assert_exits(data, True)
    plain = to_dict(report_from_dict(data))
    eid = plain["leads"][0]["source_refs"][position - 1]["evidence_id"]
    result = project_evidence_slice(plain, evidence_id=eid)
    assert result["status"] == "ok" and result["match_count"] == 1
    assert result["lead_review"] == plain["meta"]["lead_review"]["items"]
    assert result["lead_review"][0]["source_groups"] == 2 and runtime["location"] not in str(result)
    assert data == original


def test_inherited_runtime_after_display_limit_stays_linked_until_withdrawn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.syspath_prepend(str(Path("plugins/fxapk-mcp/src").resolve()))
    from fxapk_mcp.report_views import project_evidence_slice

    data = captured(tmp_path)
    static, runtime = data["leads"][0]["source_refs"]
    data["leads"][0]["source_refs"] = [static] * 128
    data["endpoints"][0]["evidences"] = [runtime]
    plain = to_dict(report_from_dict(data))
    ref, = plain["endpoints"][0]["evidences"]
    eid = ref["evidence_id"]
    row, = review_leads(plain)["items"]
    assert row["claims"]["bidirectional"] and row["source_groups"] == 2
    assert row["sources_omitted"] == 1 and all(s["collection"] == "leads" for s in row["sources"])
    assert project_evidence_slice(plain, evidence_id=eid)["lead_review"] == plain["meta"]["lead_review"]["items"]
    plain["endpoints"][0]["evidences"].clear()
    assert project_evidence_slice(plain, evidence_id=eid)["status"] == "not_found"
    _assert_exits(plain, False)


@pytest.mark.parametrize("fault", ["uid", "split", "generation", "reference", "unrelated"])
def test_hidden_reference_cannot_bypass_flow_or_scope_checks(tmp_path: Path, fault: str) -> None:
    data = captured(tmp_path)
    static, runtime = data["leads"][0]["source_refs"]
    data["leads"][0]["source_refs"] = [static] * 128 + [runtime]
    flows = data["meta"]["runtime_observations"][0]["runtime"]["review_flows"]
    flow, = flows
    if fault == "uid":
        flow["uid"] += 1
    elif fault == "split":
        flows[:] = [{**flow, "in_payload": False}, {**flow, "out_payload": False}]
    elif fault == "generation":
        flow["same_connection"] = False
    elif fault == "reference":
        runtime["scope"] = "batch_reference"
    else:
        runtime["location"] += "-other"
    row, = review_leads(data)["items"]
    assert not row["claims"]["bidirectional"] and "bidirectional_missing" in row["gaps"]
    assert row["claims"]["contacted"] is (fault in ("split", "generation"))
    assert row["claims"]["declaration"] and row["claims"]["draft_eligible"]
    assert row["source_groups"] == (1 if fault == "reference" else 2)
    letter, = build_letters(data)
    assert "双向业务" not in letter["body_md"] and not letter["lead_review"]["claims"]["bidirectional"]


def test_runtime_tail_mcp_matches_coordinates_and_respects_scan_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.syspath_prepend(str(Path("plugins/fxapk-mcp/src").resolve()))
    from fxapk_mcp.report_views import project_evidence_slice

    plain = to_dict(report_from_dict(captured(tmp_path)))
    static, runtime = plain["leads"][0]["source_refs"]
    eid = runtime["evidence_id"]
    plain["leads"][0]["source_refs"] = [static] * 128 + [{**runtime, "location": "other"}]
    result = project_evidence_slice(plain, evidence_id=eid)
    assert result["match_count"] == 1 and "lead_review" not in result
    plain["leads"][0]["source_refs"] = [static] * 999 + [runtime]
    result = project_evidence_slice(plain, evidence_id=eid)
    assert result["status"] == "ok" and result["lead_review"][0]["claims"]["bidirectional"]
    plain["leads"][0]["source_refs"].append(static)
    result = project_evidence_slice(plain, evidence_id=eid)
    assert result["status"] == "partial" and result["truncated"] and "lead_review" not in result


@pytest.mark.parametrize("limit", ["flow_limit", "observation_limit", "runtime_limit", "binding_limit"])
def test_real_runtime_scan_limit_marks_unfinished_without_erasing_positive_proof(tmp_path: Path, limit: str) -> None:
    data = captured(tmp_path)
    meta = data["meta"]
    observations = meta["runtime_observations"]
    obs, = observations
    flows = obs["runtime"]["review_flows"]
    good, = flows
    single = {**good, "in_payload": False}
    if limit == "flow_limit":
        flows[:] = [single] * 128 + [good]
    elif limit == "observation_limit":
        weak = {**obs, "runtime": {**obs["runtime"], "review_flows": [single]}}
        observations[:] = [weak] * 128 + [obs]
    elif limit == "runtime_limit":
        meta["runtime_observation_overflow"] = True
        flows[:] = [single]
    else:
        bindings = data["endpoints"][0]["enrichment"]["config_runtime_bindings"]
        bindings.extend([bindings[0]] * 128)
        flows[:] = [single]
    row, = review_leads(data)["items"]
    assert limit in row["gaps"] and "bidirectional_missing" not in row["gaps"]
    assert not row["claims"]["bidirectional"] and row["claims"]["bidirectional_incomplete"]
    plain = to_dict(report_from_dict(data))
    assert plain["meta"]["lead_review"]["items"][0]["claims"] == row["claims"]
    assert build_digest(plain)["lead_review"]["items"][0]["claims"] == row["claims"]
    page = render_to_string(report_from_dict(plain))
    assert 'data-bidirectional="incomplete"' in page and "双向业务复核未完成" in page
    letter, = build_letters(plain)
    assert "双向业务复核未完成" in letter["body_md"] and letter["lead_review"]["claims"] == row["claims"]
    flows[0] = good
    observations[0] = obs
    row, = review_leads(data)["items"]
    assert limit in row["gaps"] and row["claims"]["bidirectional"]
    assert not row["claims"].get("bidirectional_incomplete")


def test_late_method_still_requires_a_bound_receipt(tmp_path: Path) -> None:
    from tests.test_lead_review import imported

    data = imported(tmp_path)
    lead = data["leads"][0]
    runtime, exact = lead["source_refs"]
    lead["source_refs"] = [runtime] * 128 + [exact]
    row = review_leads(data)["items"][0]
    assert row["claims"]["reference"] == "exact" and "hasValue" in row["methods"][0]["method"]
    exact["locator"]["instruction_offset"] = 333
    row = review_leads(data)["items"][0]
    assert row["claims"]["reference"] == "missing" and "receipt_mismatch" in row["gaps"]


def test_late_declaration_and_bridge_call_preserve_binding_and_event_limit() -> None:
    from tests.test_runtime_links import bridge

    data = bridge()
    lead = data["leads"][0]
    call, = lead["source_refs"]
    lead["source_refs"] = [call] * 130 + [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]
    row, = review_leads(data)["items"]
    assert row["claims"]["declaration"] and row["claims"]["bridge_called"] and len(row["observations"]) == 128
    lead["source_refs"] = [lead["source_refs"][-1]] * 128 + [call]
    row, = review_leads(data)["items"]
    assert row["claims"]["bridge_called"] and len(row["observations"]) == 1 and row["source_groups"] == 2
    call["locator"]["json_pointer"] = "/wrong"
    row, = review_leads(data)["items"]
    assert not row["claims"]["bridge_called"] and "bridge_scope_mismatch" in row["conflicts"]


def test_hidden_references_group_by_artifact_after_admission(tmp_path: Path) -> None:
    data = captured(tmp_path)
    static, runtime = data["leads"][0]["source_refs"]
    static["provenance"] = {"artifact_sha256": "b" * 64}
    related = {**static, "location": "classes2.dex"}
    weak = {**runtime, "scope": "batch_reference", "provenance": {"artifact_sha256": "c" * 64}}
    for refs in ([weak, related] + [static] * 128 + [runtime], [runtime] + [static] * 128 + [related, weak]):
        data["leads"][0]["source_refs"] = refs
        row, = review_leads(data)["items"]
        assert row["source_groups"] == 2 and row["sources_omitted"] == 3
        assert row["claims"]["bidirectional"] and "reference_only" in row["gaps"]


def test_recipient_instances_reach_their_own_letters_digest_html_and_evaluation(tmp_path: Path) -> None:
    from fxapk.core.clue_metrics import clue_ref
    from fxapk.report.clue_predictions import export_predictions, replay_predictions
    from fxapk.report.review import build_review

    data = captured(tmp_path)
    data["meta"].update(tool_version="1", ruleset_digest="abcd")
    a, = data["leads"]
    a.update(where_to_request="甲服务商", evidence_to_obtain=["开户记录"])
    b = deepcopy(a)
    b.update(where_to_request="乙服务商", evidence_to_obtain=["托管记录"])
    b["source_refs"].pop()
    b["source_refs"][0]["locator"] = {"slot": 2}
    data["leads"].append(b)
    expected = {}
    for n, records in enumerate(([a, b], [b, a], [{**b, "where_to_request": "丙服务商"}, a])):
        current = {**data, "leads": records}
        current["meta"] = {**data["meta"], "lead_review": {"items": [{"id": "STALE"}]}}
        original = deepcopy(current)
        review = build_review(current, data)
        cards = {r["recipient"]: r for r in review["items"]}
        assert len({r["id"] for r in cards.values()}) == 2
        assert len({r["object_id"] for r in cards.values()}) == 1
        summary = build_digest(current)["lead_review"]["items"]
        assert len(summary) == 2 and {r["id"] for r in summary} == {r["id"] for r in cards.values()}
        drafts = build_letters(current)
        assert len(drafts) == 2
        path = tmp_path / f"input-{n}.json"
        path.write_text(json.dumps(current), encoding="utf-8")
        tool = CliRunner()
        out = tmp_path / f"review-{n}.html"
        result = tool.invoke(cli.app, ["report-review", str(path), "--out", str(out)])
        assert result.exit_code == 0, result.output
        page = out.read_text(encoding="utf-8")
        export = export_predictions(path)
        assert len(export["candidates"]) == len(export["bindings"]) == 2
        assert len({r["clue_ref"] for r in export["candidates"]}) == 2
        assert all(v not in json.dumps(export, ensure_ascii=False) for v in ("服务商", "example.test", "pcap"))
        for row in export["bindings"]:
            party = records[row["position"]]["where_to_request"]
            item = cards[party]
            assert row["object_ref"] == clue_ref(current["meta"]["sample_sha256"], "DOMAIN", a["value"])
            assert row["clue_ref"] == item["id"]
            assert page.count(f'data-review-id="{item["id"]}"') == 1
            letter, = [draft for draft in drafts if draft["recipient"] == party]
            assert letter["lead_review"] == next(s for s in summary if s["id"] == item["id"])
            assert item["id"][:12] in letter["body_md"]
            assert letter["lead_review"]["claims"]["bidirectional"] is (party == "甲服务商")
            assert ("开户记录" in letter["body_md"]) is (party == "甲服务商")
            assert ("托管记录" in letter["body_md"]) is (party != "甲服务商")
            assert not letter["lead_review"]["claims"]["operator_verified"]
            assert expected.setdefault(party == "甲服务商", item["id"]) == item["id"]
        if n == 2:
            assert cards["丙服务商"]["previous"]["recipient"] == "乙服务商"
            assert cards["甲服务商"]["change"] == ["unchanged"]
        predictions, _, _, _ = replay_predictions(export, path)
        assert len(predictions) == 2 and original == current
        changed = deepcopy(export)
        changed["bindings"].reverse()
        with pytest.raises(ValueError, match="report_binding_mismatch"):
            replay_predictions(changed, path)


def test_legacy_locations_need_exclusive_support_and_do_not_replace_precise_coordinates(tmp_path: Path) -> None:
    from fxapk.report.clue_predictions import export_predictions
    from fxapk.report.review import build_review
    from tests.test_lead_changes import lead, report

    a = lead("api", "建议调证", slot=1)
    b = lead("api", "建议调证", "provider B", slot=2)
    b["source_refs"] = [{"source": "dex", "location": "classes.dex", "scope": "case_evidence"}]
    path = tmp_path / "legacy.json"
    data = report([a, b])
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="ambiguous_clue_ref"):
        export_predictions(path)
    assert build_review(data, data)["comparison"]["counts"]["incomparable"] == 1

    b["source_refs"][0]["location"] = "classes2.dex"
    data = report([a, b])
    path.write_text(json.dumps(data), encoding="utf-8")
    bindings = export_predictions(path)["bindings"]
    assert len(bindings) == 2
    assert bindings[0]["anchors"][0].startswith("occ-v1-")
    assert bindings[1]["anchors"][0].startswith("location-")
    a["source_refs"].append({"source": "dex", "location": "classes3.dex", "scope": "case_evidence"})
    new = report([b, a])
    view = build_review(new, data)
    assert len(view["items"]) == 2
    assert {(r["position"], r["recipient"], r["id"]) for r in view["items"]} == {
        (1, "provider B", bindings[1]["clue_ref"]), (2, "provider A", bindings[0]["clue_ref"]),
    }
    assert view["comparison"]["counts"]["incomparable"] == 0


def test_ambiguous_occurrences_remain_visible_without_inventing_a_pair(tmp_path: Path) -> None:
    from fxapk.report.clue_predictions import export_predictions
    from fxapk.report.review import build_review

    data = captured(tmp_path)
    data["meta"].update(tool_version="1", ruleset_digest="abcd")
    other = deepcopy(data["leads"][0])
    other.update(where_to_request="另一个服务商", evidence_to_obtain=["另项材料"])
    data["leads"].append(other)
    review = build_review(data, deepcopy(data))
    assert len(review["items"]) == 2 and review["comparison"]["counts"]["incomparable"] == 1
    assert all("ambiguous_identity" in r["conflicts"] and r["change"] == ["incomparable"] for r in review["items"])
    drafts = build_letters(data)
    assert len(drafts) == 2 and all("实例待核" in x["body_md"] for x in drafts)
    assert all(("另项材料" in x["body_md"]) == (x["recipient"] == "另一个服务商") for x in drafts)
    path = tmp_path / "ambiguous.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="ambiguous_clue_ref"):
        export_predictions(path)


def test_comparison_with_duplicate_roles_removed_and_incomparable_objects() -> None:
    from fxapk.report.review import build_review
    from tests.test_lead_changes import lead, report

    a = lead("same", "建议调证", "A", slot=1)
    b = lead("same", "建议调证", "B", slot=2)
    old = report([a, b, lead("lost", "建议调证")])
    new = report([{**b, "where_to_request": "C"}, a])
    result = build_review(new, old)
    rows = {r["recipient"]: r for r in result["items"]}
    assert rows["C"]["previous"]["recipient"] == "B" and rows["A"]["change"] == ["unchanged"]
    assert rows["provider A"]["historical"] and rows["provider A"]["change"] == ["removed"]
    assert result["comparison"]["counts"]["recipient_changed"] == 1
    blocked = build_review(new, {"meta": {}})
    assert all(r["change"] == ["incomparable"] and "sample_not_aligned" in r["conflicts"] for r in blocked["items"])


def test_inherited_candidate_points_back_to_endpoint_and_never_a_fictitious_lead() -> None:
    from fxapk.core.integrity import evidence_id
    from fxapk.core.phase2.inventory import _stable_parent_id, candidate_id
    from fxapk.report.review import build_review
    from tests.test_lead_changes import lead, report

    item = lead("test", "建议调证")
    ref, = item.pop("source_refs")
    ref["evidence_id"] = eid = evidence_id(ref["source"], ref["location"])
    endpoint = {"value": item["value"], "kind": "domain", "evidences": [ref]}
    data = report([item])
    data["endpoints"] = [endpoint]
    row, = build_review(data, package_id="p")["items"]
    parent, _ = _stable_parent_id("endpoints", endpoint)
    assert row["sources"][0]["candidate_id"] == candidate_id("p", "endpoints", parent, eid, "case_evidence")
    ref["location"] = "changed"
    row, = build_review(data, package_id="p")["items"]
    assert not row["sources"][0]["candidate_id"] and "evidence_id_mismatch" in row["gaps"]


def test_bridge_export_rejects_stale_observation_and_restricted_free_text(monkeypatch) -> None:
    monkeypatch.syspath_prepend(str(Path("plugins/fxapk-mcp/src").resolve()))
    from fxapk_mcp.report_views import project_evidence_slice

    from tests.test_runtime_links import bridge

    data = bridge()
    stored = data["meta"]["lead_review"]["items"][0]
    assert stored["claims"]["bridge_called"]
    data["meta"]["lead_review"]["items"][0]["id"] = "UNTRUSTED"
    lead = data["leads"][0]
    eid = lead["source_refs"][0]["evidence_id"]
    lead["source_refs"][0]["locator"]["json_pointer"] = "/UNTRUSTED"
    digest = build_digest(data)["lead_review"]
    safe = project_evidence_slice(data, evidence_id=eid)["lead_review"]
    assert safe == digest["items"] and not safe[0]["claims"]["bridge_called"]
    assert "UNTRUSTED" not in str(safe) and "TestBridge" not in str(safe)


def test_script_shaped_text_and_missing_location_in_old_report(tmp_path: Path) -> None:
    from tests.test_lead_changes import lead, report

    marker = '<script>alert("demo")</script>'
    item = lead("example", "建议调证", marker)
    item["where_to_request"] = marker + "测" * 1500
    item["value"] = marker + "值" * 1500
    item["source_refs"][0].pop("location")
    path = tmp_path / "old.json"
    path.write_text(json.dumps(report([item])), encoding="utf-8")
    out = tmp_path / "out.html"
    got = CliRunner().invoke(cli.app, ["report-review", str(path), "--out", str(out)])
    assert got.exit_code == 0, (got.output, got.exception)
    html = out.read_text(encoding="utf-8")
    head = html.split('id="evidence-review"', 1)[1].split("</section>", 1)[0]
    assert marker not in html and "&lt;script&gt;" in head and "测" * 1500 in head
    assert html.count("值" * 1500) == 1 and 'href="#lead-1"' in head and 'id="lead-1"' in html
    assert "位置缺失" in head and "未脱敏" in got.stderr and not got.stdout
    assert 'href="http' not in head and "<script" not in head


def test_review_reuses_templates_without_sharing_report_data(monkeypatch: pytest.MonkeyPatch) -> None:
    from jinja2 import Environment

    from fxapk.report import html
    from tests.test_lead_changes import lead, report

    compiled = []
    compile_template = Environment.compile

    def record(self, source, name=None, *args, **kwargs):
        compiled.append(name)
        return compile_template(self, source, name, *args, **kwargs)

    monkeypatch.setattr(Environment, "compile", record)
    html._filesystem_environment.cache_clear()
    first = report([lead("alpha", "建议调证", "<alpha>")])
    other = report([lead("beta", "建议调证", "<beta>")])
    page = render_to_string(report_from_dict(first))
    second = render_to_string(report_from_dict(other))
    assert "&lt;alpha&gt;" in page and "&lt;beta&gt;" not in page
    assert "&lt;beta&gt;" in second and "&lt;alpha&gt;" not in second
    assert render_to_string(report_from_dict(first)) == page
    assert compiled.count("report.html.j2") == compiled.count("lead_review.html.j2") == 1


def test_review_keeps_repeated_sources_in_order_and_counts_omitted() -> None:
    from fxapk.core.lead_review import MAX_REFS
    from tests.test_lead_changes import lead, report

    item = lead("repeat", "建议调证")
    ref, = item["source_refs"]
    item["source_refs"] = [ref, ref] + [{**ref, "location": f"classes.dex#{i}"} for i in range(MAX_REFS)]
    data = report([item])
    plain, = review_leads(data, all_leads=True)["items"]
    row, = review_leads(data, all_leads=True, package_id="p")["items"]
    assert row["source_count"] == MAX_REFS + 2 and row["sources_omitted"] == 2
    assert [r["location"] for r in row["sources"]] == [r["location"] for r in item["source_refs"][:MAX_REFS]]
    assert MAX_REFS == 128
    assert len({s["group"] for s in row["sources"]}) == MAX_REFS - 1
    assert row["source_groups"] == MAX_REFS + 1
    assert row["sources"][0]["candidate_id"] and row["sources"][0] == row["sources"][1]
    assert all(s["candidate_id"] is None for s in plain["sources"])
    for source in row["sources"]:
        source["candidate_id"] = None
    assert row == plain


def test_large_offline_review_preserves_every_open_row_origin_and_source() -> None:
    from tests.test_lead_changes import lead, report

    items = [lead(f"object{i}", "建议调证", f"recipient{i}") for i in range(320)]
    for i, item in enumerate(items):
        item["source_refs"][0]["location"] = f"classes.dex#method{i:04d}"
    html = render_to_string(report_from_dict(report(items)))
    panel = html.split('id="evidence-review"', 1)[1].split("</section>", 1)[0]
    rows = panel.split('<details class="review-row" open ')[1:]
    assert len(rows) == len(items)
    for index, (row, item) in enumerate(zip(rows, items, strict=True), 1):
        assert f'href="#lead-{index}"' in row and f'id="lead-{index}"' in html
        assert item["value"] in html and item["where_to_request"] in row
        assert item["source_refs"][0]["location"] in row
        assert all(text in row for text in ("受文依据", "不能据此认定运营主体", "待补依据", "下一步"))


def test_optional_panels_load_on_demand_and_keep_their_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    from jinja2 import FileSystemLoader

    from fxapk.core.models import Report
    from fxapk.core.upload_config.model import unsupported_memory_limit
    from fxapk.report import html

    loaded: list[str] = []
    source = FileSystemLoader.get_source

    def record(self, environment, template):
        loaded.append(template)
        return source(self, environment, template)

    monkeypatch.setattr(FileSystemLoader, "get_source", record)
    html._filesystem_environment.cache_clear()
    empty = render_to_string(Report("example.test", {}, [], [], [], []))
    assert loaded == ["report.html.j2"]
    panels = {
        "upload_config.html.j2": ({"upload_config": unsupported_memory_limit()}, "未运行上传配置核查"),
        "case_closure.html.j2": ({"closure": {
            "status": "complete", "targets": [], "target_selection": {"repack_excluded": 2},
            "checks": [{"id": "coverage", "status": "warn", "reason": "<partial>"}],
        }}, "&lt;partial&gt;"),
        "visibility.html.j2": ({"jadx_receipt": {"scan": {"files_scanned": 3, "files_total": 7}}}, "3/7"),
    }
    combined = {}
    for filename, (meta, marker) in panels.items():
        loaded.clear()
        page = render_to_string(Report("example.test", meta, [], [], [], []))
        assert loaded == [filename]
        assert marker in page and marker not in empty
        assert "<partial>" not in page
        combined.update(meta)
    loaded.clear()
    page = render_to_string(Report("example.test", combined, [], [], [], []))
    assert not loaded and all(marker in page for _, marker in panels.values())
    assert "重打包件隔离" in page and "结论的保留意见" in page
    assert render_to_string(Report("example.test", {}, [], [], [], [])) == empty


def test_all_report_templates_keep_autoescaping_and_offline_literals() -> None:
    from importlib import resources

    templates = resources.files("fxapk.report") / "templates"
    names = {entry.name for entry in templates.iterdir() if entry.name.endswith(".j2")}
    assert {"report.html.j2", "lead_review.html.j2", "upload_config.html.j2",
            "case_closure.html.j2", "visibility.html.j2"} <= names
    for name in names:
        text = (templates / name).read_text(encoding="utf-8")
        assert "|safe" not in text and "| safe" not in text, name
        assert "http://" not in text and "https://" not in text, name


def test_optional_evidence_sections_load_only_their_own_template(monkeypatch: pytest.MonkeyPatch) -> None:
    from jinja2 import FileSystemLoader

    from fxapk.core.models import Report
    from fxapk.report import html

    loaded: list[str] = []
    source = FileSystemLoader.get_source

    def record(self, environment, template):
        loaded.append(template)
        return source(self, environment, template)

    monkeypatch.setattr(FileSystemLoader, "get_source", record)
    html._filesystem_environment.cache_clear()
    empty = render_to_string(Report("example.test", {}, [], [], [], []))
    assert loaded == ["report.html.j2"]
    member = {"name": "classes2.dex", "status": "partial", "hit_count": 3}
    sections = {
        "ios_bundle": ({"app_name": "<mobile>", "is_encrypted": True}, ["&lt;mobile&gt;", "FairPlay"]),
        "windows_pe": ({"primary_member": "<desktop>", "is_packed": True}, ["&lt;desktop&gt;", "高熵"]),
        "web_supplement": (None, ['id="web-supplement"', "网页补采状态未记录"]),
        "web_observations": ([], ['id="web-observations"', "来源未认证"]),
        "dex_query": ({"receipts": [{"members": [member]}]}, ["classes2.dex · partial · hits 3"]),
        "runtime_diagnostics": ({"items": [{"event": "<trace>"}]}, ["&lt;trace&gt;", "closure_evaluated=False"]),
    }
    for key, (value, expected) in sections.items():
        loaded.clear()
        page = render_to_string(Report("example.test", {key: value}, [], [], [], []))
        assert loaded == [f"{key}.html.j2"]
        assert all(s in page and s not in empty for s in expected)
    loaded.clear()
    meta = {key: value for key, (value, _) in sections.items()}
    mixed = render_to_string(Report("example.test", meta, [], [], [], []))
    assert not loaded and all(s in mixed for _, terms in sections.values() for s in terms)
    assert render_to_string(Report("example.test", {}, [], [], [], [])) == empty


def test_enrichment_keeps_provider_status_and_coverage_across_renders() -> None:
    from fxapk.core.models import Endpoint, Evidence, Lead, LeadCategory, Report
    from tests.test_overseas_targets import _routing_candidate

    value = _routing_candidate("review")
    endpoint = Endpoint(value=value, kind="domain", enrichment={
        "source_status": {"asn": {"status": "hit"}, "icp": {"status": "failed"}},
        "asn": {"country": "US", "org": "<network>"},
        "icp": {"subject": "<registry>"},
    })
    lead = Lead(category=LeadCategory.DOMAIN, value=value, advice="建议调证",
                source_refs=[Evidence(source="dex", location="classes.dex")])
    report = Report("example.test", {"overseas_targets": []}, [lead], [endpoint], [], [])
    first = render_to_string(report)
    assert 'id="overseas-targets"' in first and "未画像 1 个" in first
    assert "&lt;network&gt;" in first and "registry" not in first
    endpoint.enrichment["source_status"] = {"asn": {"status": "failed"}, "icp": {"status": "hit"}}
    second = render_to_string(report)
    assert "&lt;registry&gt;" in second and "&lt;network&gt;" not in second
    endpoint.enrichment.clear()
    third = render_to_string(report)
    assert "未富化" in third and "registry" not in third and "&lt;network&gt;" not in third


def test_offline_apk_keeps_mined_sources_linked_to_report_and_draft(tmp_path: Path) -> None:
    import hashlib
    from html import unescape

    from tests.test_phase_b_differential import CONFIG_VALUE, _synthetic_apk, _synthetic_review

    apk = _synthetic_apk(tmp_path / "synthetic.apk")
    out = tmp_path / "out"
    result = CliRunner().invoke(cli.app, ["analyze", str(apk), "--offline", "--out", str(out)])
    assert result.exit_code == 0, (result.output, result.exception)
    report = json.loads((out / "synthetic.json").read_bytes())
    digest = json.loads((out / "digest.json").read_bytes())
    page = (out / "synthetic.html").read_text(encoding="utf-8")
    sample = hashlib.sha256(apk.read_bytes()).hexdigest()
    assert report["meta"]["sample_sha256"] == digest["sha256"] == sample
    assert report["meta"]["lead_review"] == digest["lead_review"] == _synthetic_review(sample)
    leads = report["leads"]
    assert len(leads) == len(digest["leads"]) == 12
    config, = [x for x in leads if x["category"] == "REMOTE_CONFIG"]
    assert config["value"] == CONFIG_VALUE and config["advice"] == "待核"
    source, = config["source_refs"]
    assert (source["source"], source["location"]) == ("dex", "dex-string[27]")
    assert sum(len(item["source_refs"]) for item in leads) == 15
    assert page.count('class="review-row" open') == 11 and "另有 1 条无需调证" in page
    for pos, item in enumerate(leads, 1):
        identity = [sample, item["category"], item["value"]]
        key = hashlib.sha256(json.dumps(identity, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        marker = f'data-review-id="{key}"'
        target = f'id="lead-{pos}"'
        if item["advice"] == "无需调证":
            assert item["category"] == "IP" and marker not in page and target not in page
        else:
            assert page.count(marker) == page.count(target) == 1
            card = unescape(page.split(marker)[1].split("</details>")[0])
            summary = card.split("</summary>")[0]
            assert f'href="#lead-{pos}"' in summary
            assert f'data-advice="{item["advice"]}"' in summary
            assert f'<b>{item["advice"]}</b>' in summary
            if item["where_to_request"]:
                assert item["where_to_request"] in card
            assert all(request in card for request in item["evidence_to_obtain"])
            assert item["value"] in unescape(page.split(target)[1].split("</tr>")[0])
            sources = card.split('class="rev-sources">')[1].split("</div></div>")[0].split("</div>")
            for ref in item["source_refs"]:
                assert any(f'<b>{ref["source"]}</b>' in source and ref["evidence_id"] in source
                           and f'<code>{ref["location"]}</code>' in source for source in sources)
        if item["category"] == "BACKEND_CREDENTIAL":
            assert item["value"] not in json.dumps(digest, ensure_ascii=False)
            entry, = [x for x in digest["leads"] if x["category"] == item["category"]]
            assert "脱敏" in entry["value"]
        else:
            entry, = [x for x in digest["leads"] if [sample, x["category"], x["value"]] == identity]
        assert entry["advice"] == item["advice"]
    draft, = [x for x in leads if x["advice"] == "建议调证"]
    assert draft["category"] == "BACKEND_CREDENTIAL"
    path, = [p for p in (out / "letters").glob("*.md") if p.name != "index.md"]
    letter = path.read_text(encoding="utf-8")
    assert draft["value"] in letter and draft["where_to_request"] in letter
    assert all(ref["evidence_id"] in letter for ref in draft["source_refs"])
    assert all(request in letter for request in draft["evidence_to_obtain"])


@pytest.mark.parametrize(("count", "batch_layout"), [(191, False), (192, True)])
def test_large_review_batches_layout_without_changing_offline_content(count: int, batch_layout: bool) -> None:
    from tests.test_lead_changes import lead, report

    items = [
        lead(f"entry{i:03d}", "待核" if i % 2 else "建议调证", f"desk{i:03d}")
        for i in range(count)
    ]
    for i, item in enumerate(items):
        item["source_refs"][0]["location"] = f"classes.dex#read{i:03d}"
    page = render_to_string(report_from_dict(report(items)))
    head, body = page.split("<body>", 1)
    assert ' id="' not in head
    assert head.count("<script>") == int(batch_layout)
    assert ("#evidence-review ~ section { contain:layout style }" in head) is batch_layout
    assert ("data-review-loading" in head) is batch_layout
    assert "data-review-loading" not in head.split("<head>", 1)[0] + body
    if batch_layout:
        setup = head.split("<script>", 1)[1].split("</script>", 1)[0]
        assert "!location.hash" in setup
        assert setup.index('addEventListener("readystatechange"') < setup.index('setAttribute("data-review-loading"')
        assert 'removeAttribute("data-review-loading")' in setup
        screen = head.split("@media screen {", 1)[1].split("\n  }", 1)[0]
        assert "[data-review-loading] .review-row" in screen
        assert "[data-review-loading] #evidence-review ~ section" in screen
    panel = body.split('id="evidence-review"', 1)[1].split("</section>", 1)[0]
    rows = panel.split('<details class="review-row" open ')[1:]
    assert len(rows) == count
    positions = [*range(1, count + 1, 2), *range(2, count + 1, 2)]
    for pos, row in zip(positions, rows, strict=True):
        item = items[pos - 1]
        assert f'href="#lead-{pos}"' in row and item["where_to_request"] in row
        assert f'<b>{item["advice"]}</b>' in row
        target = body.split(f'id="lead-{pos}"', 1)[1].split("</tr>", 1)[0]
        assert item["value"] in target and item["where_to_request"] in target
        source = item["source_refs"][0]["location"]
        assert source in row and source in target


def test_review_compiles_only_tables_with_visible_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from jinja2 import FileSystemLoader

    from fxapk.report import html
    from tests.test_lead_changes import lead, report

    tables = {
        "CRYPTO_RECIPE": "crypto_recipe",
        "CONFIG_KEY": "config_key",
        "SDK_SERVICE": "sdk",
        "PAYMENT": "payment",
        "CONTACT": "contact",
        "CHANNEL": "other",
    }
    loaded: list[str] = []
    source = FileSystemLoader.get_source

    def record(self, environment, template):
        loaded.append(template)
        return source(self, environment, template)

    monkeypatch.setattr(FileSystemLoader, "get_source", record)
    html._filesystem_environment.cache_clear()
    network = lead("first", "待核")
    empty = render_to_string(report_from_dict(report([network])))
    assert loaded == ["report.html.j2", "lead_review.html.j2"]
    loaded.clear()
    rows = [network]
    for category, name in tables.items():
        item = {**lead(name, "待核"), "category": category, "value": f"<{name}>"}
        skipped = {**item, "value": f"skip-{name}", "advice": " 无需调证 "}
        hidden = render_to_string(report_from_dict(report([network, skipped])))
        assert "另有 1 条判为“无需调证”" in hidden and "skip-" + name not in hidden
        assert not loaded
        rows.extend((skipped, item))
        page = render_to_string(report_from_dict(report(rows)))
        assert loaded == [f"{name}_leads.html.j2"]
        loaded.clear()
        assert page.count(f'id="lead-{len(rows)}"') == 1
        assert f'href="#lead-{len(rows)}"' in page
        assert f'&lt;{name}&gt;' in page and f'<{name}>' not in page
        assert f'id="lead-{len(rows)-1}"' not in page
    assert page.count("另有 1 条判为“无需调证”") == len(tables)
    assert all(f"&lt;{name}&gt;" in page for name in tables.values())
    assert render_to_string(report_from_dict(report([network]))) == empty
    assert not loaded


def _review_in_browser(tmp_path: Path, page: str, exercise: str) -> dict:
    import subprocess
    from html import unescape

    from fxapk.report.pdf import find_browser

    browser = find_browser()
    assert browser, "复核页交互测试需要 Chrome、Edge 或 Chromium"
    instrument = """
    <script>
    const sourceReads = new Map();
    let lastObjectReads = 0;
    const text = Object.getOwnPropertyDescriptor(Node.prototype, "textContent");
    Object.defineProperty(Node.prototype, "textContent", {...text, get() {
      if (this.closest?.("#lead-26")) lastObjectReads++;
      if (this.classList?.contains("rev-sources")) {
        const row = this.closest(".review-row");
        sourceReads.set(row, (sourceReads.get(row) || 0) + 1);
      }
      return text.get.call(this);
    }});
    </script>"""
    probe = """
    <script>
    (() => {
      const rows = [...document.querySelectorAll(".review-row")];
      const control = key => document.getElementById("review-" + key);
      const visible = () => rows.filter(r => !r.hidden).map(r => r.querySelector(".review-origin").hash);
      const reads = () => rows.map(r => sourceReads.get(r) || 0);
      const state = () => ({visible: visible(), open: rows.map(r => r.open),
                            page: document.querySelector(".review-nav [role=status]").textContent});
      const result = {initial: visible(), initialReads: reads()};
    """ + exercise + """
      const output = document.createElement("pre");
      output.setAttribute("id", "probe-result");
      output.textContent = JSON.stringify(result);
      document.body.replaceChildren(output);
    })();
    </script>"""
    path = tmp_path / "review.html"
    path.write_text(page.replace("</head>", instrument + "</head>").replace("</body>", probe + "</body>"),
                    encoding="utf-8")
    response = subprocess.run([
        browser, "--headless=new", "--dump-dom", "--no-first-run", "--disable-background-networking",
        "--disable-component-update", "--disable-extensions", "--host-resolver-rules=MAP * ~NOTFOUND",
        f"--user-data-dir={tmp_path / 'profile'}", path.as_uri(),
    ], timeout=60, check=True, capture_output=True, encoding="utf-8", errors="replace")
    assert '<pre id="probe-result">' in response.stdout, response.stderr[-500:]
    return json.loads(unescape(response.stdout.split('<pre id="probe-result">', 1)[1].split("</pre>", 1)[0]))


def test_review_source_search_uses_complete_rows_in_review_order(tmp_path: Path) -> None:
    from html import unescape

    from tests.test_lead_changes import lead, report

    items = [lead(f"lookup{i:02d}", "待核" if i % 2 else "建议调证") for i in range(26)]
    for i, item in enumerate(items):
        ref, = item["source_refs"]
        item["source_refs"].append({
            **ref, "location": f"classes2.dex#MixedCase<{i:02d}>&read", "locator": {"slot": i + 2},
        })
    page = render_to_string(report_from_dict(report(items)))
    rows = page.split('<details class="review-row" open ')[1:]
    order = [*range(0, 26, 2), *range(1, 26, 2)]
    assert len(rows) == len(items)
    for row, i in zip(rows, order, strict=True):
        card = row.split("</details>", 1)[0]
        assert f'href="#lead-{i + 1}"' in card
        sources = unescape(card.split('class="rev-sources">', 1)[1])
        assert all(f'<code>{ref["location"]}</code>' in sources for ref in items[i]["source_refs"])
        assert f"MixedCase<{(i + 1) % 26:02d}>" not in sources
    from fxapk.report.review import build_review

    data = report(items)
    comparison = render_to_string(report_from_dict(data), review=build_review(data, deepcopy(data)))
    result = _review_in_browser(tmp_path, comparison, """
      const search = term => {
        control("source").value = term;
        control("source").dispatchEvent(new Event("input", {bubbles: true}));
        return visible();
      };
      control("object").value = "LOOKUP25";
      result.blocked = [];
      for (const [field, value] of [["change", "added"], ["gap", "conflict"], ["advice", "建议调证"]]) {
        control(field).value = value;
        const hits = search("mixedcase");
        result.blocked.push([control(field).value, hits, reads(), lastObjectReads]);
        control(field).value = "";
      }
      result.single = search("mIXedcase<25>&rEad");
      result.objectReads = lastObjectReads;
      result.filteredReads = reads();
      control("object").value = "";
      result.all = search("mixedcase");
      result.next = search("MiXedCase<23>");
      result.miss = search("not-in-source");
      control("clear").click();
      result.reset = visible();
      result.finalReads = reads();
    """)
    first = [f"#lead-{i+1}" for i in order[:12]]
    assert result["initial"] == result["all"] == result["reset"] == first
    assert result["initialReads"] == [0] * 26
    assert result["blocked"] == [[value, [], [0] * 26, 0] for value in ("added", "conflict", "建议调证")]
    assert result["objectReads"] > 0
    assert result["single"] == ["#lead-26"] and result["next"] == ["#lead-24"]
    assert result["filteredReads"] == [0] * 25 + [1]
    assert result["miss"] == [] and result["finalReads"] == [1] * 26


def test_review_print_restores_page_after_showing_all_rows(tmp_path: Path) -> None:
    from tests.test_lead_changes import lead, report

    page = render_to_string(report_from_dict(report([lead(f"print{i}", "待核") for i in range(13)])))
    assert page.count('<details class="review-row" open ') == 13
    result = _review_in_browser(tmp_path, page, """
      rows[2].open = true;
      control("next").click();
      rows[12].open = true;
      result.before = state();
      window.dispatchEvent(new Event("beforeprint"));
      result.printing = state();
      window.dispatchEvent(new Event("afterprint"));
      result.after = state();
      control("prev").click();
      result.first = state();
    """)
    origins = [f"#lead-{i}" for i in range(1, 14)]
    assert result["initial"] == origins[:12]
    assert result["before"]["visible"] == origins[12:]
    assert result["before"]["open"] == [i in (2, 12) for i in range(13)]
    assert result["printing"]["visible"] == origins and all(result["printing"]["open"])
    assert result["after"] == result["before"]
    assert result["first"]["visible"] == origins[:12]
    assert result["first"]["open"] == result["before"]["open"]
