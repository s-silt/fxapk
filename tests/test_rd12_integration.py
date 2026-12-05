from dataclasses import replace

import pytest

from fxapk.network._rd12_cross_session import Flow, _policy, review_window


def _window(count: int = 16) -> tuple[Flow, ...]:
    return tuple(Flow(1, i, 123, "assessed", 0, 0, 1, 20) for i in range(count))


def test_rd12_sealed_policy_and_bounded_decision() -> None:
    assert _policy() is not None
    for count in (16, 64):
        result = review_window(_window(count), target_uid=123)
        assert result["confidence_bp"] == 9999
        assert result["review_candidate"] is True
        assert result["closure_upgrade_allowed"] is False
        assert result["uid_override_allowed"] is False
    assert review_window(_window(15), target_uid=123)["status"] == "short_window"
    assert review_window(_window(65), target_uid=123)["status"] == "budget_exceeded"


@pytest.mark.parametrize("changes", [{"uid": 456}, {"uid": None}, {"uid": True}])
def test_rd12_rejects_foreign_unknown_or_malformed_uid(changes: dict) -> None:
    flows = _window()
    result = review_window((*flows[:-1], replace(flows[-1], **changes)), target_uid=123)
    assert result["status"] == "uid_unbound"
    assert result["confidence_bp"] is None


def test_rd12_missing_truncated_and_order() -> None:
    flows = _window()
    no_score = tuple(replace(flow, status="unassessed", rd2_bp=None) for flow in flows)
    result = review_window(no_score, target_uid=123)
    assert result["status"] == "unassessed"
    assert result["unassessed_flows"] == 16
    amended = (*tuple(replace(flow, status="truncated", rd2_bp=None) for flow in flows[:5]), *flows[5:])
    result = review_window(amended, target_uid=123)
    assert result["truncated_flows"] == 5
    assert result["confidence_bp"] == 2499
    assert result["review_candidate"] is False
    crossed = (*flows[:-1], replace(flows[-1], time_ms=3_600_000))
    assert review_window(crossed, target_uid=123)["status"] == "cross_hour_window"
    assert review_window(tuple(reversed(flows)), target_uid=123)["status"] == "invalid_window"
    assert review_window((*flows[:-1], replace(flows[-1], session=2)), target_uid=123)["status"] == "invalid_window"


def test_rd12_ledger_uses_one_verified_current_uid(monkeypatch) -> None:
    from fxapk.dynamic import pcap_ingest
    from fxapk.network import _rd2_flow_protocol

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("203.0.113."))
    calls: list[tuple[tuple[int, int], ...]] = []

    def classify(samples, proto):
        assert proto == "udp"
        calls.append(samples)
        return None

    monkeypatch.setattr(_rd2_flow_protocol, "classify_metadata", classify)
    flows = []
    attr = {}
    local = "10.0.0.2"
    for i in range(16):
        peer = f"203.0.113.{i + 1}"
        port = 45000 + i
        time = float(100 + 10 * i)
        out = pcap_ingest.Flow("udp", local, port, peer, 443, first_ts=time, last_ts=time + 4,
                              packets=3, payload_bytes=96)
        back = pcap_ingest.Flow("udp", peer, 443, local, port, first_ts=time + 1, last_ts=time + 5,
                               packets=3, payload_bytes=192)
        out.flow_shape_lengths = [(time + j, 32) for j in (0, 2, 4)]
        back.flow_shape_lengths = [(time + j, 64) for j in (1, 3, 5)]
        flows.extend((out, back))
        attr[f"udp/{peer}:443"] = {
            "uid": 123, "is_target_app": True, "attribution": "confirmed",
            "matched_by": ["remote_ip_port", "local_port", "time_window"],
        }

    summary = pcap_ingest.PcapSummary(flows=flows)
    ledger = pcap_ingest.to_ledger_dict(summary, attr)
    assert len(calls) == 16
    result = ledger["flow_window_review"]
    assert result["binding_satisfied"] is True
    assert result["unassessed_flows"] == 16
    assert result["confidence_bp"] is None
    assert result["closure_upgrade_allowed"] is False
    reversed_summary = replace(summary, flows=list(reversed(flows)))
    assert pcap_ingest.to_ledger_dict(reversed_summary, attr)["flow_window_review"] == result
    assert len(calls) == 32

    key = "udp/203.0.113.1:443"
    for replacement in ({"uid": 124}, {"uid": True}, {"matched_by": ["local_port"]}):
        altered = {**attr, key: {**attr[key], **replacement}}
        assert pcap_ingest.to_ledger_dict(summary, altered)["flow_window_review"]["status"] == "uid_unbound"
    assert len(calls) == 32
    truncated = replace(summary, parse_status="truncated")
    assert pcap_ingest.to_ledger_dict(truncated, attr)["flow_window_review"]["capture_complete"] is False
    assert len(calls) == 32


    for alteration, expected in (
        ({"last_ts": 3600.0}, "cross_hour_window"),
        ({"last_ts": 99.0}, "time_unavailable"),
        ({"last_ts": float("nan")}, "time_unavailable"),
        ({"flow_shape_lengths": [(99.0, 32)]}, "invalid_sample_span"),
        ({"flow_shape_lengths": [(3600.0, 32)]}, "invalid_sample_span"),
    ):
        modified = replace(summary, flows=[replace(flows[0], **alteration), *flows[1:]])
        assert pcap_ingest.to_ledger_dict(modified, attr)["flow_window_review"]["status"] == expected
    assert len(calls) == 32
