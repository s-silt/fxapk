"""Adversarial, generated inputs for the offline configuration evidence chain."""

from __future__ import annotations

import json

import pytest

from fxapk.core.upload_config import android, resources, trace
from fxapk.core.upload_config.model import Gap
from tests.test_upload_config import BUNDLE, URL, android_log, elf, empty, save


@pytest.mark.parametrize(
    "field,value",
    [
        ("pid", 99),
        ("uid", 999),
        ("process_start", "777"),
        ("app_proc", "org.example.other"),
        ("sample_sha", "b" * 64),
    ],
)
def test_ready_cannot_mix_runs(tmp_path, field, value):
    r, rows = android_log(tmp_path)
    rows[0][field] = value
    save(tmp_path, rows)
    with pytest.raises(Gap, match="event_process_mismatch"):
        trace.review(r, tmp_path, None, BUNDLE)
    assert "trace" not in r


@pytest.mark.parametrize(
    "filename", ["log.json", "confirm.json", "runtime-check.json", "connections.jsonl"]
)
def test_duplicate_identity_field_is_not_resolved_by_order(tmp_path, filename):
    r, rows = android_log(tmp_path)
    save(tmp_path, rows)
    f = tmp_path / filename
    f.write_bytes(f.read_bytes().replace(b"{", b'{"pid":111,', 1))
    with pytest.raises(Gap, match="ambiguous_trace_field"):
        trace.review(r, tmp_path, None, BUNDLE)
    assert "trace" not in r


@pytest.mark.parametrize("case", ["late_device", "late_host", "multiple", "unknown"])
def test_unreliable_method_cannot_turn_attempt_into_post(tmp_path, case):
    r, rows = android_log(tmp_path)
    if case == "late_device":
        rows[2]["ms"] = rows[3]["ms"] + 1
    elif case == "late_host":
        rows[2]["host_time"] = "2026-01-01T11:00:07+00:00"
    elif case == "multiple":
        rows.insert(3, dict(rows[2], method="PUT"))
    else:
        rows[2]["method"] = "UNKNOWN"
    save(tmp_path, rows)
    trace.review(r, tmp_path, None, BUNDLE)
    (ev,) = r["trace"]["events"]
    assert ev["method"] is None and ev["method_line"] is None
    assert ev["matches"] == [0] and "trace_method_ambiguous" in r["gaps"]


def test_trace_uses_only_matched_native_method_owners(tmp_path):
    r, rows = android_log(tmp_path)
    r["dex"] = [
        {
            "member": "classes.dex",
            "methods": [
                {
                    "owner": "org.example.Other",
                    "name": "sendPrivateKey",
                    "role": "private_key",
                    "method_id": 10,
                },
                {
                    "owner": "org.example.Sender",
                    "name": "uploadMnemonic",
                    "role": "mnemonic",
                    "method_id": 11,
                },
            ],
        }
    ]
    r["targets"][0]["dex_references"] = [{"member": "classes.dex", "method_id": 11}]
    rows[1]["frames"].insert(0, "org.example.Other$1.run")
    save(tmp_path, rows)
    trace.review(r, tmp_path, None, BUNDLE)
    (ev,) = r["trace"]["events"]
    assert ev["dex_frame"] == "org.example.Sender$1.run"
    assert ev["matches"] == ev["dex_matches"] == [0]
    assert ev["method"] == "POST" and ev["method_line"] == 3
    assert not r["targets"][0]["body_verified"]


@pytest.mark.parametrize("cause", ["member", "method", "name", "frame", "missing"])
def test_unbound_owner_leaves_only_target_match(tmp_path, cause):
    r, rows = android_log(tmp_path)
    method = {
        "owner": "org.example.Sender",
        "name": "uploadMnemonic",
        "role": "mnemonic",
        "method_id": 10,
    }
    r["dex"] = [{"member": "classes.dex", "methods": [method]}]
    r["targets"][0]["dex_references"] = [{"member": "classes.dex", "method_id": 10}]
    if cause == "member":
        r["dex"][0]["member"] = "classes2.dex"
    elif cause == "method":
        method["method_id"] = 11
    elif cause == "name":
        method["name"] = "anotherMethod"
    elif cause == "frame":
        rows[1]["frames"] = ["org.example.Different.run"]
    else:
        r["dex"] = []
    save(tmp_path, rows)
    trace.review(r, tmp_path, None, BUNDLE)
    (ev,) = r["trace"]["events"]
    assert ev["matches"] == [0] and not ev["dex_matches"] and ev["dex_frame"] is None


@pytest.mark.parametrize(
    "change", ["port", "stale_open", "wrong_lib", "different_protocol", "bad_event"]
)
def test_rejected_association(tmp_path, change):
    r, rows = android_log(tmp_path)
    if change == "port":
        rows[1]["port"] = 8443
    elif change == "stale_open":
        rows.insert(3, dict(rows[1], matched_path="/other", ms=115))
    elif change == "wrong_lib":
        f = tmp_path / "runtime-check.json"
        doc = json.loads(f.read_bytes())
        doc["libs"]["demo"]["sha"] = "b" * 64
        f.write_text(json.dumps(doc), encoding="utf8")
    elif change == "different_protocol":
        rows[2]["proto"] = "http"
    else:
        rows[2]["ms"] = False
    save(tmp_path, rows)
    trace.review(r, tmp_path, None, BUNDLE)
    assert not r["trace"]["events"] and "no_correlated_connect" in r["gaps"]


@pytest.mark.parametrize(
    "config",
    [
        {"upload": {"mnemonicHelp": URL}},
        {"upload": {"docs": {"mnemonicUrl": URL}}},
        {"upload": {"policy": URL}},
        {"upload": {"details": {"icon": URL}}},
        {"upload": {"details": {"url": URL}}},
        {"report": {"session": {"url": URL}}},
        {"upload": {"misc": URL}},
        {"signUp": URL},
    ],
)
def test_description_and_non_endpoint_fields_are_not_upload_evidence(config):
    r = empty()
    resources.inspect(r, "meta.json", json.dumps(config).encode())
    assert r["targets"] == []


@pytest.mark.parametrize(
    "config",
    [
        {"upload": {"mnemonic": {"url": URL}}},
        {"upload": [{"mnemonic": URL}]},
        {"uploadMnemonicUrls": [URL]},
        {"api": {"sendMnemonic": URL}},
    ],
)
def test_explicit_upload_keys_still_match(config):
    r = empty()
    resources.inspect(r, "meta.json", json.dumps(config).encode())
    (item,) = r["targets"]
    assert item["url"] == URL and item["role"] == "mnemonic"


@pytest.mark.parametrize(
    "binary",
    [
        elf().replace(b"POST", b"POSTAL"),
        elf().replace(b"getOutputStream", b"unusedRequestBodyString"),
        elf().replace(b"POST", b"GET").replace(b"/submit", b"/POST"),
        elf().replace(b"getOutputStream", b"none").replace(b"/submit", b"/getOutputStream"),
    ],
)
def test_markers_must_be_independent_of_url(binary):
    r = empty()
    android.native(r, "lib/demo.so", binary)
    assert not r["targets"]
