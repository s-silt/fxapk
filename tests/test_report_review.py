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


def test_duplicate_source_and_overflow_visible(tmp_path: Path) -> None:
    data = captured(tmp_path)
    before = review_leads(data, package_id="p")["items"][0]
    refs = data["leads"][0]["source_refs"]
    refs.extend(deepcopy(refs[0]) for _ in range(130))
    row = review_leads(data, package_id="p")["items"][0]
    assert row["source_groups"] == before["source_groups"] and row["sources_omitted"] == 4
    assert row["sources"][0]["candidate_id"].startswith("p1:")
    assert row["claims"]["bidirectional"] and "reference_limit" in row["gaps"]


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
    assert row["source_groups"] == MAX_REFS - 1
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
