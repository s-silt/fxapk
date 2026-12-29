"""Rejected saved evidence must be invisible at both report exits."""

from __future__ import annotations

from copy import deepcopy
import json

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
