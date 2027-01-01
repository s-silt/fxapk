"""Rejected saved evidence must be invisible at both report exits."""

from __future__ import annotations

from copy import deepcopy
import csv
import json
from pathlib import Path

import pytest

from fxapk.core.models import Report
from fxapk.core.upload_config import android
from fxapk.core.upload_config.model import Row, add, sha
from fxapk.core.upload_config.presentation import project_upload
from fxapk.report.digest import build_digest
from fxapk.report.html import render_to_string

_IP = "192.0.2.47"
_URL = f"https://{_IP}/collect"
_SAMPLE = sha(b"sample")
_MEMBER = sha(b"member")


def _receipt(platform: str) -> Row:
    return dict(
        schema="upload-config/1",
        scope="offline_candidates",
        platform=platform,
        network_access=False,
        sample_sha256=_SAMPLE,
        targets=[],
        libraries=[],
        dex=[],
        gaps=[],
        status="hit",
        unique_ips=[_IP],
        members=2,
    )


def _android() -> Row:
    r = _receipt("android")
    data = b"\x7fELF\0POST\0getOutputStream\0uploadMnemonic\0" + _URL.encode() + b"\0"
    android.native(r, "lib/demo.so", data)
    r["trace"] = dict(
        source="supplied_log",
        scope="connect_attempt_only",
        sha256=sha(b"trace"),
        pid="21",
        uid=84,
        process_start="76",
        ready_line=2,
        action_at="2026-01-03T02:00:00+00:00",
        source_sha256={
            name: sha(name.encode()) for name in ("log.json", "runtime-check.json", "confirm.json")
        },
        events=[
            dict(
                thread=77,
                open_line=3,
                method="POST",
                method_line=4,
                connect_line=5,
                elapsed_ms=66,
                matches=[0],
                dex_matches=[],
                dex_frame=None,
                observed_at="2026-01-03T02:00:01+00:00",
            )
        ],
    )
    return r


def _ios() -> Row:
    r = _receipt("ios")
    m = "Payload/Unit.app/Frameworks/Test.dylib"
    n = "Payload/Unit.app/Frameworks/opaque"
    lib = dict(
        status="observed",
        scope="initializer_only",
        member=m,
        sha256=_MEMBER,
        initializer_count=2,
        initializers_started=1,
        reads=[dict(member=n, sha256=sha(b"resource"))],
    )
    r.update(
        status="partial",
        gaps=["additional_initializers_not_run"],
        libraries=[lib],
        comparison=dict(
            comparison="uncompressed_member_sha256",
            peer_sha256=sha(b"peer"),
            equal_members=1,
            changed_count=1,
            only_input=0,
            only_peer=0,
            changed=[dict(member=n, sha256=sha(b"resource"), peer_sha256=sha(b"alt"))],
        ),
    )
    ref = dict(
        load="0x100",
        call="0x108",
        callee="0x200",
        channel="testseed5",
        channel_load="0x80",
        selectors=dict(url="0x208", body="0x210", send="0x220"),
    )
    add(
        r,
        _URL,
        "mnemonic",
        "initializer",
        m,
        _MEMBER,
        request_reference=ref,
        slot="0x2080",
        write="0x800",
    )
    return r


def _outputs(raw, **extra):
    meta = {"platform": raw["platform"], "sample_sha256": _SAMPLE, "upload_config": raw, **extra}
    copy = deepcopy(meta)
    report = Report("org.example.demo", meta, [], [], [], [])
    html = render_to_string(report)
    compact = build_digest({"meta": meta})["upload_config"]
    assert meta == copy
    return compact, html


def test_positive_projections_are_distinct():
    d, h = _outputs(_android())
    assert (
        d["candidate_ips"] == [_IP] and d["connect_attempts"] == 1 and d["request_references"] == 0
    )
    assert d["body_verified"] is False and d["reachability"] == "unknown"
    assert _URL in h and "1 次连接尝试" in h and "请求方法 POST" in h
    d, h = _outputs(_ios())
    assert d["status"] == "partial" and d["roles"] == {"mnemonic": 1}
    assert d["request_references"] == 1 and d["connect_attempts"] is None and d["gap_count"] == 1
    assert "与对照包内容不同" in h and "发现设置正文及发送调用" in h and "testseed5" in h
    assert not any(item in json.dumps(d) for item in (_URL, "testseed5", "opaque"))


@pytest.mark.parametrize(
    "extra",
    [
        {"sample_sha256": "b" * 64},
        {"sample_sha256": None},
        {"platform": "ios"},
        {"evidence_manifest": {"sha256": "b" * 64}},
        {"evidence_manifest": {"sha256": _SAMPLE, "status": "input_changed"}},
    ],
)
def test_no_cross_sample_or_changed_file(extra):
    d, h = _outputs(_android(), **extra)
    assert not d["candidate_ips"] and d["connect_attempts"] is None and _IP not in h
    assert "已隐藏" in h


@pytest.mark.parametrize(
    "field,value",
    [
        ("targets", True),
        ("targets", [42]),
        ("gaps", 123),
        ("libraries", [{"reads": [{}], "initializer_count": "3"}]),
        ("trace", {"events": [{}, True, {}]}),
        ("unique_ips", ["192.0.2.99"]),
        ("network_access", True),
        ("scope", "server_receipt"),
        ("status", "no_match"),
    ],
)
def test_malformed_receipts_are_never_rendered(field, value):
    d, h = _outputs({**_android(), field: value})
    assert not d["candidate_ips"] and d["connect_attempts"] is None and _IP not in h
    assert "已隐藏" in h


@pytest.mark.parametrize(
    "field,value",
    [
        ("matches", []),
        ("matches", [True]),
        ("matches", [13]),
        ("matches", [0, 0]),
        ("dex_matches", [1]),
        ("thread", None),
        ("connect_line", 3),
        ("method_line", 12),
        ("elapsed_ms", 1501),
        ("method", "discard"),
        ("observed_at", "2026-01-03T01:00:00+00:00"),
    ],
)
def test_invalid_connection_events_cannot_inflate_counts(field, value):
    r = _android()
    r["trace"]["events"][0][field] = value
    d, h = _outputs(r)
    assert d["connect_attempts"] is None and "1 次连接尝试" not in h and "discard" not in h


def test_duplicate_event_and_inconsistent_request():
    r = _android()
    r["trace"]["events"] *= 2
    d, h = _outputs(r)
    assert d["connect_attempts"] is None and "2 次连接尝试" not in h
    r = _ios()
    r["targets"][0]["request_reference"]["selectors"] = True
    d, h = _outputs(r)
    assert d["request_references"] == 0 and "发现设置正文及发送调用" not in h


@pytest.mark.parametrize(
    "field,value",
    [
        ("ip", "192.0.2.99"),
        ("host", "192.0.2.99"),
        ("port", 80),
        ("url", _URL + "?discard"),
        ("reachability", "reachable"),
        ("runtime_observed", True),
        ("body_verified", True),
    ],
)
def test_injected_claims_and_url_fields(field, value):
    r = _android()
    r["targets"][0][field] = value
    d, h = _outputs(r)
    assert (
        not d["candidate_ips"]
        and d["body_verified"] is False
        and "discard" not in h
        and _IP not in h
    )


def test_server_literal_and_redacted_path_remain_usable():
    r = _receipt("android")
    add(r, _IP + ":8443", "upload", "config", "assets/no-ext", _MEMBER, field_index=1)
    add(
        r,
        "https://" + _IP + "/token/discard",
        "private_key",
        "config",
        "assets/secret.dat",
        _MEMBER,
        field_index=2,
    )
    d, h = _outputs(r)
    assert d["candidate_ips"] == [_IP] and d["connect_attempts"] is None and "8443" in h
    assert "discard" not in h and "secret.dat" not in h
    assert "协议未知" in h


def test_absent_or_failed_projection():
    assert project_upload({}) is None and project_upload(None) is None
    raw = {
        "schema": "upload-config/1",
        "status": "failed",
        "gaps": ["discard"],
        "platform": "ios",
        "targets": [True],
    }
    d, h = _outputs(raw)
    assert d["status"] == "failed" and not d["candidate_ips"] and "discard" not in h


@pytest.mark.parametrize("bound", [False, True])
def test_stale_and_duplicate_finding_do_not_override_receipt(bound):
    from fxapk.core.models import Finding, Severity
    from fxapk.core.upload_config.integration import FINDING_ID, finding
    from fxapk.report.json import _to_jsonable

    raw = _android()
    candidate = finding(raw)
    assert candidate is not None
    expected_title = candidate.title
    candidate.title = "report-injected finding"
    candidate.severity = Severity.HIGH
    other = Finding("OTHER", "Normal finding", Severity.HIGH, "other", "other")
    meta = {
        "platform": "android",
        "sample_sha256": _SAMPLE if bound else "b" * 64,
        "upload_config": raw,
    }
    report = Report("org.example.demo", meta, [], [], [other, candidate, candidate], [])
    data = _to_jsonable(report)
    html = render_to_string(report)
    digest = build_digest(data)
    assert "report-injected finding" not in html and html.count(expected_title) == int(bound)
    assert "Normal finding" in html
    assert "report-injected finding" not in str(digest)
    assert digest["findings"]["counts"]["total"] == 1 + int(bound)
    assert [f["id"] for f in digest["findings"]["items"]] == ["OTHER"]
    assert (FINDING_ID in digest["findings"]["omitted_ids"]) is bound
    assert _to_jsonable(report) == data and candidate.title == "report-injected finding"


def _saved_upload_report(mode: str, resource: str | None) -> Row:
    from fxapk.core.infra import recompute_endpoint_tier
    from fxapk.core.leads import build_endpoint_leads
    from fxapk.core.models import Endpoint, Evidence
    from fxapk.core.pipeline import invalidate_upload_config
    from fxapk.core.upload_config.integration import endpoints
    from fxapk.report.json import to_dict

    host = "upload.example.com"
    meta: Row = {"platform": "android", "sample_sha256": _SAMPLE, "online": False}
    if mode == "absent":
        endpoint = Endpoint(kind="domain", value=host)
    else:
        receipt = _receipt("android")
        receipt["unique_ips"] = []
        add(
            receipt, f"https://{host}/collect", "upload", "config", "assets/profile",
            _MEMBER, field_index=1,
        )
        meta["upload_config"] = receipt
        endpoint, = [ep for ep in endpoints(receipt) if ep.kind == "domain"]
    if resource:
        endpoint.evidences.append(Evidence("resource", resource))
    endpoint.enrichment.update(
        tier=recompute_endpoint_tier(endpoint.evidences), rdap={"registrar": "测试注册商"},
    )
    targets = [endpoint] if endpoint.evidences else []
    leads = build_endpoint_leads(targets, online=False)
    report = Report(
        "org.example.demo", meta, leads=leads, endpoints=targets, findings=[], analyzer_status=[],
    )
    if mode == "withdrawn":
        invalidate_upload_config(report)
    saved = to_dict(report)
    if mode == "mismatch":
        saved["meta"]["sample_sha256"] = "b" * 64
    return saved


@pytest.mark.parametrize("resource,advice", [("assets/own.json", "建议调证"), ("assets/node_modules/pkg/index.js", "待核")])
def test_regrade_keeps_inline_prediction_on_the_surviving_instance(
    tmp_path: Path, resource: str, advice: str,
) -> None:
    from fxapk.core.pipeline import invalidate_upload_config
    from fxapk.core.report_io import report_from_dict
    from fxapk.core.upload_config.presentation import filter_serialized_upload_report, filter_upload_report
    from fxapk.report.clue_predictions import export_predictions
    from fxapk.report.ioc import leads_to_ioc_rows
    from fxapk.report.json import to_dict
    from fxapk.report.letters import build_letters

    data = _saved_upload_report("valid", resource)
    data["meta"].update(tool_version="1", ruleset_digest="abcd")
    data["leads"][0].update(recipient_role="registrar", predicted_verdict="invalid",
                            predicted_ownership="shared_infrastructure")
    stored = report_from_dict(data)
    invalidate_upload_config(stored)
    data["meta"].pop("upload_config")
    raw = filter_serialized_upload_report(data, None)
    filtered = filter_upload_report(report_from_dict(data), None)
    for result in (raw, to_dict(filtered), to_dict(stored)):
        row, = result["leads"]
        assert row["advice"] == advice and row["recipient_role"] == "registrar"
        path = tmp_path / "report.json"
        path.write_text(json.dumps(result), encoding="utf-8")
        candidate, = export_predictions(path)["candidates"]
        assert (candidate["predicted_verdict"], candidate["predicted_ownership"]) == (
            "invalid", "shared_infrastructure",
        )
        assert bool(build_letters(result)) == bool(leads_to_ioc_rows(result, only_investigate=True)) == (
            advice == "建议调证"
        )


@pytest.mark.parametrize("mode", ["valid", "mismatch", "withdrawn", "absent"])
@pytest.mark.parametrize("resource,remaining", [
    (None, None),
    ("assets/node_modules/pkg/index.js", "待核"),
    ("assets/own.json", "建议调证"),
])
def test_upload_exports_follow_surviving_evidence(
    tmp_path: Path, mode: str, resource: str | None, remaining: str | None,
) -> None:
    from typer.testing import CliRunner

    from fxapk import cli
    from fxapk.report.letters import build_letters
    from fxapk.report.review import build_review

    saved = _saved_upload_report(mode, resource)
    original = deepcopy(saved)
    expected = "建议调证" if mode == "valid" else remaining
    eligible = expected == "建议调证"
    advice = [expected] if expected else []
    assert [r["advice"] for r in build_digest(saved)["leads"]] == advice
    review = build_review(saved)["items"]
    assert [r["advice"] for r in review] == advice
    assert [r["claims"]["draft_eligible"] for r in review] == [eligible] * len(advice)
    drafts = build_letters(saved)
    assert saved == original

    path = tmp_path / "report.json"
    raw = json.dumps(saved, ensure_ascii=False).encode()
    path.write_bytes(raw)
    runner = CliRunner()

    def export(name: str, *flags: str) -> list[dict[str, str]]:
        dest = tmp_path / name
        result = runner.invoke(cli.app, ["export", str(path), "--out", str(dest), *flags])
        assert result.exit_code == 0, result.output
        with dest.open(encoding="utf-8-sig", newline="") as stream:
            return list(csv.DictReader(stream))

    rows = export("all.csv")
    selected = export("selected.csv", "--only-investigate")
    result = runner.invoke(cli.app, ["letters", str(path), "--out", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert path.read_bytes() == raw
    files = [p for p in (tmp_path / "letters").glob("*.md") if p.name != "index.md"]
    assert len(files) == len(drafts) == int(eligible)
    assert [r["advice"] for r in rows] == advice
    assert selected == (rows if eligible else [])
    if expected:
        row, = rows
        assert row["value"] == "upload.example.com"
        source = "upload-config:assets/profile" if mode == "valid" else f"resource:{resource}"
        assert row["source"] == source
        assert row["is_c2"] == str(eligible)
        assert row["confidence"] == ("MEDIUM" if eligible else "LOW")
    if eligible:
        draft, = drafts
        body = files[0].read_text(encoding="utf-8")
        assert draft["recipient"] == selected[0]["where_to_request"] == "域名注册商：测试注册商"
        assert draft["recipient"] in body and "RDAP/WHOIS" in body
        refs = saved["leads"][0]["source_refs"]
        assert len(draft["evidence_refs"]) == int(mode == "valid") + int(resource is not None)
        assert draft["evidence_refs"] == [
            ref["evidence_id"] for ref in refs if mode == "valid" or ref["source"] == "resource"
        ]
        for ref in refs:
            assert (ref["evidence_id"] in body) == (mode == "valid" or ref["source"] == "resource")


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("survive", [False, True])
def test_regrading_keeps_independent_requests_on_the_same_target(reverse: bool, survive: bool) -> None:
    from fxapk.core.pipeline import invalidate_upload_config
    from fxapk.core.report_io import report_from_dict
    from fxapk.core.upload_config.presentation import filter_serialized_upload_report, filter_upload_report
    from fxapk.report.ioc import leads_to_ioc_rows
    from fxapk.report.json import to_dict
    from fxapk.report.letters import build_letters

    saved = _saved_upload_report("mismatch", "assets/own.json")
    a, = saved["leads"]
    upload, independent = a["source_refs"]
    b = deepcopy(a)
    b.update(where_to_request="乙服务商", evidence_to_obtain=["乙方业务记录"], source_refs=[independent])
    a.update(where_to_request="甲服务商", evidence_to_obtain=["甲方业务记录"], source_refs=[upload])
    if survive:
        a["source_refs"].append({**independent, "location": "assets/other.json"})
    saved["leads"] = [b, a] if reverse else [a, b]
    original = deepcopy(saved)
    typed = report_from_dict(saved)
    view = project_upload(saved["meta"])
    filtered = filter_serialized_upload_report(saved, view)
    assert filtered == filter_serialized_upload_report(filtered, project_upload(filtered["meta"]))
    projected = to_dict(filter_upload_report(typed, view))
    invalidate_upload_config(typed)
    expected = {"乙服务商", "甲服务商"} if survive else {"乙服务商"}
    for data in (saved, filtered, projected, to_dict(typed)):
        drafts = build_letters(data)
        assert len(drafts) == len(expected) and {d["recipient"] for d in drafts} == expected
        for draft in drafts:
            assert ("甲方业务记录" in draft["body_md"]) is (draft["recipient"] == "甲服务商")
            assert ("乙方业务记录" in draft["body_md"]) is (draft["recipient"] == "乙服务商")
            assert len(draft["evidence_refs"]) == 1
        rows = leads_to_ioc_rows(data, only_investigate=True)
        assert len(rows) == len(expected) and {r["where_to_request"] for r in rows} == expected
    assert saved == original


def test_removing_an_unrelated_upload_keeps_both_service_providers() -> None:
    from fxapk.core.pipeline import invalidate_upload_config
    from fxapk.core.report_io import report_from_dict
    from fxapk.report.json import to_dict
    from fxapk.report.letters import build_letters

    saved = _saved_upload_report("valid", None)
    other = _saved_upload_report("absent", "assets/own.json")
    host = "other.example.com"
    endpoint, = other["endpoints"]
    endpoint["value"] = host
    row, = other["leads"]
    saved["endpoints"].append(endpoint)
    for party in ("甲", "乙"):
        ref = {**row["source_refs"][0], "location": f"assets/{party}.json"}
        saved["leads"].append({**row, "value": host, "where_to_request": party,
                               "evidence_to_obtain": [party + "方记录"], "source_refs": [ref]})
    typed = report_from_dict(saved)
    invalidate_upload_config(typed)
    assert len(typed.leads) == 2
    assert {r.where_to_request: r.evidence_to_obtain for r in typed.leads} == {"甲": ["甲方记录"], "乙": ["乙方记录"]}
    drafts = build_letters(to_dict(typed))
    assert len(drafts) == 2 and {x["recipient"] for x in drafts} == {"甲", "乙"}


def test_upload_exports_keep_independent_endpoint_and_request_without_promoting_references() -> None:
    from fxapk.report.ioc import leads_to_ioc_rows
    from fxapk.report.letters import build_letters

    saved = _saved_upload_report("mismatch", "assets/own.json")
    lead, = saved["leads"]
    upload, independent = lead["source_refs"]
    lead.update(
        source_refs=[upload], where_to_request="独立受文方", evidence_to_obtain=["独立登记记录"],
    )
    saved["leads"].append({
        **lead, "value": "reference.example.com",
        "source_refs": [{**independent, "scope": "batch_reference"}],
    })
    original = deepcopy(saved)
    draft, = build_letters(saved)
    assert draft["target"] == "upload.example.com"
    assert draft["recipient"] == "独立受文方" and "独立登记记录" in draft["body_md"]
    assert draft["evidence_refs"] == [independent["evidence_id"]]
    current, reference = leads_to_ioc_rows(saved)
    assert current["where_to_request"] == "独立受文方"
    assert current["source"] == "resource:assets/own.json"
    assert reference["value"] == "reference.example.com" and reference["advice"] == "待核"
    assert leads_to_ioc_rows(saved, only_investigate=True) == [current]
    assert saved == original
