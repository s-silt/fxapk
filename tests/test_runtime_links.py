from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pytest

from fxapk.core.lead_review import review_leads
from fxapk.core.models import Endpoint, Report
from fxapk.dynamic.addressing_events import AddressingEventCollector
from fxapk.report.json import to_dict
from tests.test_addressing_runtime import ART, BODY, CONTEXT, SAMPLE, SHA, events
from tests.test_capture_sequence_quality import complete
from tests.test_lead_changes import lead


def captured(tmp_path: Path, variant: str = "original-runtime") -> dict:
    from fxapk.dynamic.merge import merge_config_addressing

    body = tmp_path / "body"
    body.write_bytes(BODY)
    scope = {**CONTEXT, "runtime_variant": variant}
    record = {**scope, "sha256": SHA, "hash_scope": "full", "verified": True,
              "source_url": "https://cfg.example.test/config", "stored_path": body.name,
              "received_bytes": len(BODY), "declared_length": len(BODY)}
    collector = AddressingEventCollector(tmp_path, scope)
    for event in events():
        collector.on_message({"type": "send", "payload": {**event, **scope, "type": "fxapk-addressing-event-v1"}}, None)
    payload = {"package_name": "test.example.app", "runtime_variant": variant,
               "addressing_events": collector.records(), "config_body_artifacts": [record]}
    raw = json.dumps(payload).encode()
    path = tmp_path / "capture.json"
    path.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    cap = "capture:" + sha
    ep = Endpoint(kind="domain", value="api.example.test")
    art = {**ART, "source_url": record["source_url"], "domains": [ep.value]}
    ts = datetime.fromisoformat(events()[1]["observed_at"]).timestamp()
    flow = {"proto": "tcp", "ip": "peer", "port": 443, "uid": 10100, "sni": [ep.value],
            "out_payload": True, "in_payload": True, "attributed": True,
            "same_connection": True, "first_ts": ts-5, "last_ts": ts+8}
    observation = {"capture_ref": cap, "kind": "domain", "value": ep.value, "eligible": True,
                   "contact_evidence_refs": [cap + "::pcap"],
                   "runtime": {"variant": variant, "target_attributed": True, "review_flows": [flow]}}
    run = {**complete(1), "target_uid": 10100, "runtime_report_sha256": sha, "runtime_variant": variant}
    if variant == "modified-runtime":
        run.update(kind="bypass", identity_which="wrapper")
    data = Report(package_name="test.example.app", meta={"sample_sha256": SAMPLE, "remote_config_artifacts": [art],
                  "capture_rounds": [run], "runtime_observations": [observation]}, leads=[], endpoints=[ep],
                  findings=[], analyzer_status=[])
    assert merge_config_addressing(data, str(path))["bindings"] == 1
    result = to_dict(data)
    item = lead("api", "建议调证")
    item.update(where_to_request="测试网络服务商", evidence_to_obtain=["测试记录"])
    item["source_refs"].append({"source": "runtime-pcap", "location": cap + "::pcap", "scope": "case_evidence"})
    result["leads"] = [item]
    return result


@pytest.mark.parametrize("variant", ["original-runtime", "modified-runtime"])
def test_positive_origin_and_transport_are_independent_of_ownership(tmp_path: Path, variant: str) -> None:
    data = captured(tmp_path, variant)
    view = review_leads(data)
    row = view["items"][0]
    assert view["quality"]["default"] == "complete"
    assert view["quality"]["strict"] == ("complete" if variant == "original-runtime" else "partial")
    assert all(row["claims"][k] for k in ("consumed", "contacted", "bidirectional", "draft_eligible"))
    assert not row["claims"]["operator_verified"]
    assert all(e["variant"] == variant for e in row["observations"])


@pytest.mark.parametrize("fault", ["uid", "scope", "port", "peer", "time", "sample", "identity", "out", "in", "generation",
                                   "background", "withdrawn", "ambiguous"])
def test_cross_scope_flow_never_upgrades(tmp_path: Path, fault: str) -> None:
    data = captured(tmp_path)
    meta = data["meta"]
    obs = meta["runtime_observations"][0]
    run = meta["capture_rounds"][0]
    flow = obs["runtime"]["review_flows"][0]
    if fault == "scope":
        obs["capture_ref"] = "capture:"+"f"*64
    elif fault == "sample":
        run["sample_sha256"] = "b"*64
    elif fault == "identity":
        run["identity_which"] = "unknown"
    elif fault == "withdrawn":
        data["leads"][0]["source_refs"].pop()
    elif fault == "ambiguous":
        meta["capture_rounds"].append(dict(run))
    else:
        field, value = {
            "uid": ("uid", 10101), "port": ("port", 444), "peer": ("sni", ["other.example.test"]),
            "time": ("last_ts", flow["first_ts"] + 1), "generation": ("same_connection", False),
            "out": ("out_payload", False), "in": ("in_payload", False), "background": ("attributed", False),
        }[fault]
        flow[field] = value
    row = review_leads(data)["items"][0]
    assert not row["claims"]["bidirectional"]
    assert row["claims"]["declaration"]
    if fault == "identity":
        assert review_leads(data)["quality"]["default"] != "complete"


def bridge(kind: str = "call") -> dict:
    from fxapk.dynamic.capture_provenance import capture_scope
    from fxapk.dynamic.event_origin import RuntimePayload, bind_event
    from fxapk.dynamic.merge import _add_runtime_jsbridge_leads

    app = "test.example.app"
    event = {"event": kind, "iface": "TestBridge", "method": "read", "ts": 1740000000000,
             "capture_context": {"pid": 123, "sample_sha256": SAMPLE, "package": app, "uid": 10100,
                                 "script_sha256": "e"*64}}
    payload = {"jsbridge_events": [event], "package_name": app, "runtime_variant": "original-runtime"}
    source = RuntimePayload(payload, json.dumps(payload).encode(), "fixture.json")
    record = {**complete(1), "target_uid": 10100, "runtime_report_sha256": source.sha256}
    data = Report(app, {"sample_sha256": SAMPLE, "capture_rounds": [record]}, [], [], [], [])
    hint = "TestBridge.read" if kind == "call" else "TestBridge"
    with capture_scope("capture:" + source.sha256, verified=True):
        evt = bind_event(source, "jsbridge_events", 0, event)
        assert _add_runtime_jsbridge_leads(data, [hint], {hint: [evt]}) == 1
    return to_dict(data)


def test_verified_bridge_registration_and_call_differ() -> None:
    for kind in ("call", "register"):
        data = bridge(kind)
        row = review_leads(data)["items"][0]
        assert row["claims"]["bridge_called"] is (kind == "call")
        assert row["claims"]["bridge_registered"] is (kind == "register")
        assert not row["claims"]["bidirectional"]
        data["package_name"] = "other.example.app"
        row = review_leads(data)["items"][0]
        assert not row["claims"]["bridge_called"] and not row["claims"]["bridge_registered"]
        assert "bridge_scope_mismatch" in row["conflicts"]


@pytest.mark.parametrize("fault", ["none", "generation", "tuple", "other_domain", "other_uid"])
def test_real_flow_review_keeps_connections_and_domains_separate(monkeypatch, fault: str) -> None:
    from fxapk.dynamic import _capture_review, capture, pcap_ingest

    remote, local = "198.51.100.80", "10.0.0.5"
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip == remote)
    target = "api.example.test"
    outgoing = pcap_ingest.Flow("tcp", local, 5560, remote, 443, payload_bytes=65,
                                first_ts=11.0, last_ts=15.0, sni={target}, payload_epochs=[(1, 12., 14.)])
    incoming = pcap_ingest.Flow("tcp", remote, 443, local, 5561 if fault == "tuple" else 5560,
                                payload_bytes=56, first_ts=13.0, last_ts=16.0,
                                payload_epochs=[(2 if fault == "generation" else 1, 13., 15.)])
    flows = [outgoing, incoming]
    if fault == "other_domain":
        outgoing.sni = {"other.example.test"}
        flows.append(pcap_ingest.Flow("tcp", local, 5521, remote, 443, payload_bytes=51,
                                      first_ts=11., last_ts=16., sni={target}))
    summary = pcap_ingest.PcapSummary(flows=flows)
    attr = {f"tcp/{remote}:443": {"uid": 10100, "is_target_app": fault != "other_uid"}}
    ep = Endpoint(kind="domain", value=target)
    sources = [("floor", summary)]
    capture._annotate_runtime_endpoints([ep], summary, attr, source_summaries=sources)
    verified = {}
    count = capture._count_same_conn_target_bidirectional(summary, attr, labeled_sources=sources,
                                                          verified_windows=verified)
    _capture_review.bind_verified_windows([ep], verified)
    review, = ep.enrichment["runtime"]["review_flows"]
    assert count == int(fault in ("none", "other_domain"))
    assert review["attributed"] is (fault != "other_uid")
    assert review["same_connection"] is (fault == "none")
    if fault == "none":
        assert review["in_payload"] and review["out_payload"]
        assert (review["first_ts"], review["last_ts"], review["generation"]) == (12., 15., 1)
