"""Focused offline synthetic tests for fxapk.ebpf-events.v1 ingestion and review-only merge."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from fxapk.core.models import OBSERVED_CONTACT_SOURCES, Report
from fxapk.dynamic import socket_attr
from fxapk.dynamic.capabilities import (
    CAP_ADB,
    CAP_DEVICE,
    CAP_DEVICE_TCPDUMP,
    CAP_OFFLINE_EBPF_INGEST,
    CAP_ROOT_CAPTURE,
    offline_ebpf_capability_summary,
    resolve,
)
from fxapk.dynamic.ebpf_ingest import (
    EBPF_EVENTS_SCHEMA,
    EBPF_RUNTIME_SOURCE,
    ORIGINAL_APK_IDENTITY,
    REVIEW_ONLY_OWNERSHIP_REASON,
    UNMODIFIED_RUNTIME_VARIANT,
    EbpfCallerProvenance,
    EbpfIngestLimits,
    endpoints_from_ebpf,
    ingest_ebpf_bytes,
    ingest_ebpf_file,
    validate_caller_provenance,
)
from fxapk.dynamic.merge import merge_and_rerender, merge_ebpf_events
from fxapk.dynamic.socket_attr import (
    PcapConn,
    PcapEndpoint,
    SocketEntry,
    UidSockets,
    attribute_connections,
    attribute_endpoints,
)

SAMPLE_SHA = "a" * 64
DIGEST_1 = "1" * 64
PKG = "com.example.synthetic"
TARGET_UID = 10234
OTHER_UID = 10555
WIN_START = 1_700_000_000.0
WIN_END = 1_700_000_120.0


def _jsonl(records: list[dict[str, Any]]) -> bytes:
    return ("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n").encode("utf-8")


def _provenance(raw: bytes, **overrides: Any) -> EbpfCallerProvenance:
    defaults: dict[str, Any] = {
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        "sample_sha256": SAMPLE_SHA,
        "package_name": PKG,
        "target_uid": TARGET_UID,
        "capture_id": "offline-cap-001",
        "window_start_ts": WIN_START,
        "window_end_ts": WIN_END,
        "runtime_variant": UNMODIFIED_RUNTIME_VARIANT,
        "apk_identity_which": ORIGINAL_APK_IDENTITY,
        "provenance_authority": "signed_offline_ledger",
    }
    defaults.update(overrides)
    return EbpfCallerProvenance(**defaults)


def _socket_record(**overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "schema": EBPF_EVENTS_SCHEMA,
        "event_type": "socket_connect",
        "ts": WIN_START + 10.0,
        "uid": TARGET_UID,
        "proto": "tcp6",
        "local_ip": "::ffff:10.0.2.15",
        "local_port": 45678,
        "remote_ip": "::ffff:198.51.100.10",
        "remote_port": 443,
        "state": "established",
    }
    rec.update(overrides)
    return rec


def _tls_record(event_type: str = "tls_write", **overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "schema": EBPF_EVENTS_SCHEMA,
        "event_type": event_type,
        "ts": WIN_START + 12.0,
        "uid": TARGET_UID,
        "proto": "tcp",
        "local_ip": "10.0.2.15",
        "local_port": 45678,
        "remote_ip": "198.51.100.10",
        "remote_port": 443,
        "byte_length": 256,
        "tls_library": "boringssl",
        "tls_version": "TLSv1.3",
        "alpn": "h2",
    }
    rec.update(overrides)
    return rec


def test_ingest_valid_socket_and_tls_metadata_review_only_with_competing_uid() -> None:
    # Different local_port (49999 vs 45678): target UID owns exclusive 5-tuple with bidirectional TLS payload.
    raw = _jsonl([
        _socket_record(),
        _socket_record(
            event_type="socket_connect",
            ts_ns=int((WIN_START + 15.0) * 1_000_000_000),
            ts=None,
            uid=OTHER_UID,
            local_port=49999,
            remote_ip="198.51.100.10",
            remote_port=443,
        ),
        {
            "schema": EBPF_EVENTS_SCHEMA,
            "event_type": "tls_handshake",
            "ts": WIN_START + 11.0,
            "uid": TARGET_UID,
            "remote_ip": "198.51.100.10",
            "remote_port": 443,
            "tls_library": "conscrypt",
            "tls_version": "TLSv1.3",
        },
        _tls_record("tls_write", byte_length=512),
        _tls_record("tls_read", ts=WIN_START + 13.0, byte_length=1024),
    ])
    prov = _provenance(raw)
    result = ingest_ebpf_bytes(raw, prov)

    assert result.status == "attributed"
    assert result.review_only is False
    assert result.exclusive_uid_ownership_verified is True
    assert result.artifact_hash_matched is True
    assert result.provenance_verified is True
    assert result.unmodified_runtime is True
    assert result.eligible_for_attribution is True
    assert len(result.accepted_events) == 5
    assert len(result.target_events) == 4
    assert result.non_target_uid_events == 1
    assert result.observed_uids == (TARGET_UID, OTHER_UID)
    # IPv4-mapped IPv6 normalized to dotted IPv4.
    assert result.accepted_events[0].local_ip == "10.0.2.15"
    assert result.accepted_events[0].remote_ip == "198.51.100.10"

    receipt = result.to_receipt()
    assert receipt["status"] == "attributed"
    assert receipt["review_only"] is False
    assert receipt["exclusive_uid_ownership_verified"] is True
    assert receipt["eligible_for_attribution"] is True
    assert receipt["socket_metadata_event_count"] == 1
    assert receipt["tls_metadata_event_count"] == 3
    assert receipt["tls_total_bytes"] == 1536
    assert "tls_unique_digest_count" not in receipt
    assert receipt["capabilities"]["live_capture_capable"] is False
    assert receipt["capabilities"]["plaintext_layer_granted"] is False
    assert receipt["capabilities"]["offline_ingest_only"] is True
    assert receipt["capabilities"]["review_only"] is False
    assert receipt["capabilities"]["positive_attribution_granted"] is True
    assert receipt["capabilities"]["exclusive_uid_ownership_proven"] is True

    assert EBPF_RUNTIME_SOURCE not in OBSERVED_CONTACT_SOURCES
    eps = endpoints_from_ebpf(result)
    assert len(eps) == 1
    assert eps[0].value == "198.51.100.10"
    assert eps[0].evidences[0].source == EBPF_RUNTIME_SOURCE

    # Shared 5-tuple with competing UID on the SAME local_port MUST stay review_only with zero endpoints!
    shared_raw = _jsonl([
        _socket_record(),
        _socket_record(uid=OTHER_UID, local_port=45678, remote_ip="198.51.100.10", remote_port=443),
        _tls_record("tls_write", byte_length=512),
        _tls_record("tls_read", ts=WIN_START + 13.0, byte_length=1024),
    ])
    shared_res = ingest_ebpf_bytes(shared_raw, _provenance(shared_raw))
    assert shared_res.status == "review_only"
    assert shared_res.review_only is True
    assert shared_res.exclusive_uid_ownership_verified is False
    assert shared_res.eligible_for_attribution is False
    assert REVIEW_ONLY_OWNERSHIP_REASON in shared_res.gaps
    assert endpoints_from_ebpf(shared_res) == []


def test_rejects_self_attested_provenance_and_raw_event_authority() -> None:
    raw = _jsonl([_socket_record()])

    ok_dict, errs_dict = validate_caller_provenance({"verified": True, "target_uid": TARGET_UID})
    assert ok_dict is False
    assert "invalid_provenance_type" in errs_dict

    for bad_auth in ("", "self_attested", "jsonl", "capture_boolean", "true", "producer_declared"):
        res = ingest_ebpf_bytes(raw, _provenance(raw, provenance_authority=bad_auth))
        assert res.status == "rejected"
        assert res.provenance_verified is False
        assert res.eligible_for_attribution is False
        assert endpoints_from_ebpf(res) == []

    # Self-attested and raw-event authority fields inside JSONL are rejected even with valid caller provenance.
    for self_field in (
        {"is_target_app": True},
        {"verified": True},
        {"target_uid": TARGET_UID},
        {"unmodified_runtime": True},
        {"runtime_variant": UNMODIFIED_RUNTIME_VARIANT},
        {"provenance_verified": True},
        {"package_name": PKG},
        {"sample_sha256": SAMPLE_SHA},
        {"exclusive_uid_verified": True},
        {"same_capture": True},
    ):
        tampered = _jsonl([_socket_record(**self_field)])
        res = ingest_ebpf_bytes(tampered, _provenance(tampered))
        assert res.status == "rejected"
        assert res.rejected_counts.get("self_attested_field") == 1
        assert res.accepted_events == ()


def test_rejects_unverified_hash_modified_runtime_non_original_and_weak_uid() -> None:
    raw = _jsonl([_socket_record()])

    # Wrong artifact SHA-256.
    bad_hash = ingest_ebpf_bytes(raw, _provenance(raw, artifact_sha256="f" * 64))
    assert bad_hash.status == "rejected"
    assert bad_hash.reason == "artifact_sha256_mismatch"
    assert bad_hash.provenance_verified is False
    assert endpoints_from_ebpf(bad_hash) == []

    # Modified runtime and wrapper identity are permitted (connect-only stays review_only; unmodified_runtime=False).
    mod = ingest_ebpf_bytes(raw, _provenance(raw, runtime_variant="modified-runtime", apk_identity_which="wrapper"))
    assert mod.status == "review_only"
    assert mod.unmodified_runtime is False
    assert mod.eligible_for_attribution is False
    assert endpoints_from_ebpf(mod) == []

    # Unknown / repackaged APK identity MUST still be rejected.
    for bad_identity in ("unknown", "repackaged"):
        repack = ingest_ebpf_bytes(raw, _provenance(raw, apk_identity_which=bad_identity))
        assert repack.status == "rejected"
        assert repack.reason == "apk_identity_not_original"

    # Weak / non-app UIDs (root, system, bool, negative).
    for bad_uid in (0, 1000, -1, True):
        res = ingest_ebpf_bytes(raw, _provenance(raw, target_uid=bad_uid))
        assert res.status == "rejected"
        assert "invalid_target_uid" in res.provenance_errors


def test_time_window_and_timestamp_validation() -> None:
    raw = _jsonl([
        _socket_record(ts=WIN_START - 1.5),  # within 2s skew tolerance -> accepted for review
        _socket_record(ts=WIN_END + 1.5, local_port=45679),  # within 2s skew tolerance -> accepted for review
        _socket_record(ts=WIN_START - 5.0, local_port=45680),  # out of window
        _socket_record(ts=WIN_END + 5.0, local_port=45681),  # out of window
        _socket_record(ts=WIN_START - 1.75, ts_ns=int((WIN_START - 2.25) * 1e9), local_port=45685),
        _socket_record(ts=WIN_END + 2.25, ts_ns=int((WIN_END + 1.75) * 1e9), local_port=45686),
        _socket_record(ts=123.45, local_port=45682),  # monotonic/non-epoch
        _socket_record(ts=1_700_000_010_000, local_port=45683),  # ms mistakenly in ts
        _socket_record(ts=WIN_START + 5.0, ts_ns=int((WIN_START + 50.0) * 1e9), local_port=45684),
    ])
    res = ingest_ebpf_bytes(raw, _provenance(raw))
    assert res.status == "partial"
    assert res.eligible_for_attribution is False
    assert REVIEW_ONLY_OWNERSHIP_REASON in res.gaps
    assert len(res.accepted_events) == 2
    assert res.rejected_counts["out_of_window"] == 4
    assert res.rejected_counts["invalid_timestamp"] == 2
    assert res.rejected_counts["timestamp_mismatch"] == 1

    edge = _jsonl([
        _socket_record(ts=WIN_START, ts_ns=int(WIN_START) * 1_000_000_000 - 1),
        _socket_record(ts=WIN_END, ts_ns=int(WIN_END) * 1_000_000_000 + 1),
    ])
    rejected = ingest_ebpf_bytes(edge, _provenance(edge, clock_skew_tolerance_s=0))
    assert not rejected.accepted_events
    assert rejected.rejected_counts["out_of_window"] == 2

    # Invalid caller window fails closed.
    bad_win = ingest_ebpf_bytes(raw, _provenance(raw, window_start_ts=WIN_END, window_end_ts=WIN_START))
    assert bad_win.status == "rejected"
    assert bad_win.reason == "invalid_time_window"


def test_numeric_bounds_structured_rejection_from_bytes_and_file(tmp_path: Path) -> None:
    huge_pos = 10**400
    huge_neg = -(10**400)

    out_of_range_records = [
        _socket_record(ts=huge_pos),
        _socket_record(ts=huge_neg),
        _socket_record(ts=None, ts_ns=huge_pos),
        _socket_record(ts=None, ts_ns=253_402_300_800 * 1_000_000_000),
        _tls_record("tls_write", byte_length=huge_pos),
        _tls_record("tls_read", byte_length=None, length=huge_pos),
        _socket_record(uid=huge_pos),
        _socket_record(local_port=huge_pos),
        _socket_record(remote_port=huge_pos),
    ]
    raw = _jsonl(out_of_range_records)
    ebpf_file = tmp_path / "huge_ints.jsonl"
    ebpf_file.write_bytes(raw)
    prov = _provenance(raw)

    for res in (ingest_ebpf_bytes(raw, prov), ingest_ebpf_file(ebpf_file, prov)):
        assert res.status == "rejected"
        assert res.accepted_events == ()
        assert res.rejected_counts["invalid_timestamp"] == 4
        assert res.rejected_counts["invalid_byte_length"] == 2
        assert res.rejected_counts["invalid_uid"] == 1
        assert res.rejected_counts["invalid_field"] == 2

    # Out-of-range integers in caller provenance window/skew also fail closed without OverflowError.
    valid_raw = _jsonl([_socket_record()])
    valid_file = tmp_path / "valid_for_bad_prov.jsonl"
    valid_file.write_bytes(valid_raw)
    for overrides, expected_reason in (
        ({"window_start_ts": huge_pos}, "invalid_time_window"),
        ({"window_end_ts": huge_pos}, "invalid_time_window"),
        ({"window_start_ts": huge_neg}, "invalid_time_window"),
        ({"clock_skew_tolerance_s": huge_pos}, "invalid_clock_skew_tolerance"),
    ):
        bad_prov = _provenance(valid_raw, **overrides)
        for res in (ingest_ebpf_bytes(valid_raw, bad_prov), ingest_ebpf_file(valid_file, bad_prov)):
            assert res.status == "rejected"
            assert res.reason == expected_reason
            assert res.provenance_verified is False


def test_bounded_total_bytes_records_lines_depth_and_length() -> None:
    # Total byte bound fails closed.
    raw = _jsonl([_socket_record(), _socket_record(local_port=45679)])
    small_bytes = EbpfIngestLimits(max_total_bytes=64)
    res_bytes = ingest_ebpf_bytes(raw, _provenance(raw), limits=small_bytes)
    assert res_bytes.status == "rejected"
    assert res_bytes.reason == "ebpf_size_limit"
    assert res_bytes.truncated is True
    assert res_bytes.accepted_events == ()

    # Record count bound fails closed (never silently truncates competing UIDs).
    three = _jsonl([
        _socket_record(local_port=40001),
        _socket_record(local_port=40002),
        _socket_record(local_port=40003, uid=OTHER_UID),
    ])
    res_recs = ingest_ebpf_bytes(three, _provenance(three), limits=EbpfIngestLimits(max_records=2))
    assert res_recs.status == "rejected"
    assert res_recs.reason == "ebpf_record_limit"
    assert res_recs.truncated is True
    assert res_recs.eligible_for_attribution is False
    assert res_recs.accepted_events == ()

    # Line byte limit rejects only that line and records gap.
    long_line = json.dumps(_socket_record()) + (" " * 512)
    mixed_lines = (long_line + "\n" + json.dumps(_socket_record(local_port=40010)) + "\n").encode("utf-8")
    res_line = ingest_ebpf_bytes(mixed_lines, _provenance(mixed_lines), limits=EbpfIngestLimits(max_line_bytes=400))
    assert res_line.status == "partial"
    assert len(res_line.accepted_events) == 1
    assert res_line.rejected_counts["line_size_limit"] == 1

    # Non-finite JSON, duplicate JSON key, deep nesting, over-limit byte_length.
    bad_json_lines = "\n".join([
        '{"schema":"fxapk.ebpf-events.v1","event_type":"socket_connect","ts":NaN,"uid":10234}',
        '{"schema":"fxapk.ebpf-events.v1","event_type":"socket_connect","ts":1700000010,"uid":10234,"uid":10555}',
        '{"schema":"fxapk.ebpf-events.v1","event_type":"socket_connect","ts":1700000010,"uid":10234,"a":[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]}',
        json.dumps(_tls_record("tls_write", byte_length=2000)),
        json.dumps(_socket_record()),
    ]).encode("utf-8")
    res_strict = ingest_ebpf_bytes(
        bad_json_lines,
        _provenance(bad_json_lines),
        limits=EbpfIngestLimits(max_json_depth=8, max_reported_length=1024),
    )
    assert res_strict.status == "partial"
    assert len(res_strict.accepted_events) == 1
    assert res_strict.rejected_counts["non_finite_json"] == 1
    assert res_strict.rejected_counts["duplicate_json_key"] == 1
    assert res_strict.rejected_counts["json_depth_limit"] == 1
    assert res_strict.rejected_counts["invalid_byte_length"] == 1


def test_never_retains_emits_or_logs_plaintext_sni_identifiers_or_plain_hashes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_a = "SUPER_SECRET_TLS_PLAINTEXT_9911"
    secret_b = "Bearer_SECRET_SESSION_TOKEN_8822"
    secret_c = "CLIENT_RANDOM_MASTER_KEY_7733"
    secret_d = "NESTED_PAYLOAD_EXTRACT_6644"
    secret_sni = "secret-user-token-5544.example.invalid"
    secret_comm = "SecretProcToken_4433"
    secret_conn = "conn-secret-token-3322"
    secret_lib = "CustomLibToken_2211"
    secret_alpn = "custom-alpn-1100"

    raw = _jsonl([
        _tls_record("tls_write", plaintext=secret_a),
        _tls_record("tls_read", authorization=secret_b),
        _tls_record("tls_handshake", nss_keylog=secret_c),
        {"schema": EBPF_EVENTS_SCHEMA, "event_type": "tls_read", "ts": WIN_START + 5.0,
         "uid": TARGET_UID, "byte_length": 16, "nested": {"payload_excerpt": secret_d}},
        _tls_record("tls_write", payload_sha256=DIGEST_1),
        _tls_record("tls_read", digest_sha256=DIGEST_1),
        _tls_record("tls_handshake", sni=secret_sni),
        _socket_record(comm=secret_comm),
        _socket_record(conn_id=secret_conn),
        _socket_record(pid=4321),
        _socket_record(tid=4322),
        _socket_record(fd=99),
        _tls_record("tls_handshake", tls_library=secret_lib),
        _tls_record("tls_handshake", alpn=secret_alpn),
        _tls_record("tls_write", byte_length=128),
    ])
    with caplog.at_level(logging.DEBUG):
        res = ingest_ebpf_bytes(raw, _provenance(raw))

    assert res.status == "partial"
    assert len(res.accepted_events) == 1
    assert res.rejected_counts["forbidden_plaintext_field"] == 6
    assert res.rejected_counts["forbidden_privacy_field"] == 6
    assert res.rejected_counts["invalid_protocol_enum"] == 2

    receipt = res.to_receipt()
    receipt_json = json.dumps(receipt, ensure_ascii=False)
    endpoints = endpoints_from_ebpf(res)
    surface = receipt_json + "\n" + repr(res) + "\n" + repr(endpoints) + "\n" + caplog.text

    sentinels = (
        secret_a,
        secret_b,
        secret_c,
        secret_d,
        secret_sni,
        secret_comm,
        secret_conn,
        secret_lib,
        secret_alpn,
        DIGEST_1,
    )
    for sentinel in sentinels:
        assert sentinel not in surface
        # Plain hash of sensitive tokens must not be emitted as a substitute either.
        assert hashlib.sha256(sentinel.encode("utf-8")).hexdigest() not in surface
        assert hashlib.sha256(sentinel.encode("utf-8")).hexdigest()[:16] not in surface


def test_no_false_capability_from_offline_ebpf_evidence() -> None:
    plan_only = resolve("floor-only", {CAP_OFFLINE_EBPF_INGEST, "ebpf", "ebpf_offline"})
    assert plan_only.ready is False
    assert plan_only.available == frozenset()
    assert plan_only.degraded_to is None
    assert plan_only.plaintext_reachable == ()
    assert plan_only.plaintext_best is None

    floor_caps = {CAP_ADB, CAP_DEVICE, CAP_DEVICE_TCPDUMP, CAP_ROOT_CAPTURE}
    plan_both = resolve("both", floor_caps | {CAP_OFFLINE_EBPF_INGEST})
    assert plan_both.ready is True
    assert plan_both.degraded_to == "floor-only"
    assert plan_both.plaintext_best is None
    assert CAP_OFFLINE_EBPF_INGEST not in plan_both.available

    summary = offline_ebpf_capability_summary(provenance_verified=True, unmodified_runtime=True)
    assert summary["offline_ingest_only"] is True
    assert summary["review_only"] is True
    assert summary["live_capture_capable"] is False
    assert summary["live_kernel_probe_supported"] is False
    assert summary["plaintext_layer_granted"] is False
    assert summary["pcap_correlation_granted"] is False
    assert summary["positive_attribution_granted"] is False
    assert summary["exclusive_uid_ownership_proven"] is False
    assert summary["unmodified_runtime_only"] is True


@pytest.mark.parametrize("bound", [False, True])
@pytest.mark.parametrize("request_key", [None, "pcap_remotes", "base_sockets"])
def test_merge_pcap_rejection_projection(tmp_path: Path, bound: bool, request_key: str | None) -> None:
    path = tmp_path / "events.jsonl"
    raw = _jsonl([_socket_record()])
    path.write_bytes(raw)
    report = Report(PKG, {"online": False, "sample_sha256": SAMPLE_SHA}, [], [], [], [])
    # Even empty inputs request correlation. An omitted input must not add rejection fields.
    options = {request_key: []} if request_key else {}
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw) if bound else None, **options)
    receipt = report.meta["runtime_ebpf_ingest"]
    assert stats is not receipt
    assert stats["status"] == receipt["status"] == ("review_only" if bound else "rejected")
    fields = ["pcap_ebpf_used", "pcap_correlation_status", "pcap_correlation_reason"]
    for record in (stats, receipt):
        if request_key is None:
            assert not set(fields).intersection(record)
        elif not bound:
            assert record["pcap_ebpf_used"] is False
            assert record["pcap_correlation_status"] == "rejected"
            assert record["pcap_correlation_reason"] == "missing_caller_provenance"
        else:
            assert record["pcap_ebpf_used"] is False
            assert record["pcap_correlation_status"] == "no_match"
            assert record["pcap_correlation_reason"] == "ebpf_pcap_no_matching_5tuple"


def test_unbound_pcap_and_base_socket_table_fail_closed_without_affecting_ordinary_pcap(
    tmp_path: Path,
) -> None:
    # eBPF-specific socket table combine path is removed from socket_attr.
    assert not hasattr(socket_attr, "uid_sockets_from_ebpf")
    assert not hasattr(socket_attr, "merge_ebpf_socket_table")

    # Ordinary PCAP attribution behavior remains completely untouched.
    base_entry_target = SocketEntry(
        "tcp", "10.0.2.15", 41001, "198.51.100.20", 443, "established", TARGET_UID,
        first_ts=WIN_START + 20.0, last_ts=WIN_START + 20.0,
    )
    base_entry_other = SocketEntry(
        "tcp", "10.0.2.15", 42002, "198.51.100.20", 443, "established", OTHER_UID,
        first_ts=WIN_START + 21.0, last_ts=WIN_START + 21.0,
    )
    base_table = UidSockets(
        target_uid=TARGET_UID,
        package=PKG,
        entries=[base_entry_target, base_entry_other],
        by_remote={("198.51.100.20", 443): [base_entry_target, base_entry_other]},
        by_conn={
            ("tcp", 41001, "198.51.100.20", 443): [base_entry_target],
            ("tcp", 42002, "198.51.100.20", 443): [base_entry_other],
        },
    )
    remote_attr = attribute_endpoints([("198.51.100.20", 443)], base_table)
    assert remote_attr[("198.51.100.20", 443)]["attribution"] == "ambiguous"
    assert remote_attr[("198.51.100.20", 443)]["target_uid_among_candidates"] is True

    conn_attr = attribute_connections(
        [
            PcapEndpoint(
                remote_ip="198.51.100.20",
                remote_port=443,
                proto="tcp",
                conns=[PcapConn(local_port=41001, first_ts=WIN_START + 19.5, last_ts=WIN_START + 20.5)],
            )
        ],
        base_table,
    )
    assert conn_attr[("tcp", "198.51.100.20", 443)]["attribution"] == "confirmed"
    assert conn_attr[("tcp", "198.51.100.20", 443)]["is_target_app"] is True

    # Offline eBPF + unbound PCAP / base_sockets must fail closed with fixed reason and zero PCAP credit.
    ebpf_file = tmp_path / "unbound_pcap_ebpf.jsonl"
    raw = _jsonl([
        _socket_record(local_port=45001, remote_ip="203.0.113.99", remote_port=443, uid=TARGET_UID),
    ])
    ebpf_file.write_bytes(raw)
    prov = _provenance(raw)
    report = Report(
        package_name=PKG,
        meta={"online": False, "sample_sha256": SAMPLE_SHA},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    pcap_remotes = [
        SimpleNamespace(
            ip="203.0.113.99",
            port=443,
            proto="tcp",
            connections=[SimpleNamespace(local_port=45001, first_ts=WIN_START + 9.5, last_ts=WIN_START + 10.5)],
        )
    ]
    before_entries = list(base_table.entries)
    stats = merge_ebpf_events(
        report,
        ebpf_file,
        provenance=prov,
        pcap_remotes=pcap_remotes,
        base_sockets=base_table,
    )
    assert stats["status"] == "review_only"
    assert stats["review_only"] is True
    assert stats["merged"] == 0
    assert stats["new_leads"] == 0
    assert stats["ebpf_endpoints"] == 0
    # 5-tuple + UID PCAP correlation runs read-only without mutating base_table or fabricating endpoints.
    assert stats["pcap_ebpf_used"] is True
    assert stats["pcap_correlation_status"] == "correlated"
    assert stats["pcap_correlation_reason"] == "ebpf_pcap_5tuple_uid_correlated"
    assert stats["pcap_correlated_remotes"] == ["tcp/203.0.113.99:443"]

    receipt = report.meta["runtime_ebpf_ingest"]
    assert receipt["pcap_ebpf_used"] is True
    assert receipt["pcap_correlation_status"] == "correlated"
    assert receipt["capabilities"]["pcap_correlation_granted"] is True
    assert base_table.entries == before_entries
    assert report.endpoints == []
    assert report.leads == []

    # Bidirectional exclusive eBPF events merge endpoints without creating or elevating capture_quality.
    bidi_file = tmp_path / "bidi_ebpf.jsonl"
    bidi_raw = _jsonl([
        _socket_record(local_port=45001, remote_ip="203.0.113.99", remote_port=443, uid=TARGET_UID),
        _tls_record("tls_write", local_port=45001, remote_ip="203.0.113.99", remote_port=443, byte_length=256),
        _tls_record("tls_read", local_port=45001, remote_ip="203.0.113.99", remote_port=443, ts=WIN_START + 13.0, byte_length=512),
    ])
    bidi_file.write_bytes(bidi_raw)
    bidi_report = Report(
        package_name=PKG,
        meta={"online": False, "sample_sha256": SAMPLE_SHA},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    bidi_stats = merge_ebpf_events(
        bidi_report,
        bidi_file,
        provenance=_provenance(bidi_raw),
        pcap_remotes=pcap_remotes,
        base_sockets=base_table,
    )
    assert bidi_stats["status"] == "attributed"
    assert bidi_stats["review_only"] is False
    assert bidi_stats["ebpf_endpoints"] == 1
    assert bidi_stats["pcap_ebpf_used"] is True
    assert bidi_stats["closure_status_effect"] == "none"
    assert bidi_report.meta["runtime_ebpf_ingest"]["closure_status_effect"] == "none"
    assert any(ep.value == "203.0.113.99" for ep in bidi_report.endpoints)
    assert "capture_quality" not in bidi_report.meta
    assert base_table.entries == before_entries


def test_shared_uid_and_report_sha_match_stays_review_only_in_merge(tmp_path: Path) -> None:
    ebpf_file = tmp_path / "ebpf_events.jsonl"
    raw = _jsonl([
        _socket_record(remote_ip="198.51.100.55", remote_port=8443),
        {
            "schema": EBPF_EVENTS_SCHEMA,
            "event_type": "tls_handshake",
            "ts": WIN_START + 11.0,
            "uid": TARGET_UID,
            "remote_ip": "198.51.100.55",
            "remote_port": 8443,
            "tls_library": "boringssl",
            "tls_version": "TLSv1.3",
        },
        _tls_record("tls_write", remote_ip="198.51.100.55", remote_port=8443, byte_length=320),
    ])
    ebpf_file.write_bytes(raw)
    prov = _provenance(raw)

    def _report(package_name: str, meta: dict[str, Any]) -> Report:
        return Report(package_name=package_name, meta=meta, leads=[], endpoints=[], findings=[], analyzer_status=[])

    # Even with matching UID, package_name, and report sample_sha256, shared-UID ambiguity remains review-only.
    report = _report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
        },
    )
    stats = merge_ebpf_events(report, ebpf_file, provenance=prov)
    assert stats["status"] == "review_only"
    assert stats["reason"] == REVIEW_ONLY_OWNERSHIP_REASON
    assert stats["review_only"] is True
    assert stats["merged"] == 0
    assert stats["new_leads"] == 0
    assert stats["ebpf_endpoints"] == 0
    assert stats["ebpf_target_events"] == 3
    assert report.endpoints == []
    assert report.leads == []
    assert "runtime_merged" not in report.meta
    assert "capture_capabilities" not in report.meta

    receipt = report.meta["runtime_ebpf_ingest"]
    assert receipt["status"] == "review_only"
    assert receipt["review_only"] is True
    assert receipt["exclusive_uid_ownership_verified"] is False
    assert receipt["eligible_for_attribution"] is False
    assert receipt["artifact_hash_matched"] is True
    assert receipt["provenance_verified"] is True
    assert receipt["unmodified_runtime"] is True
    assert receipt["target_event_count"] == 3
    assert receipt["socket_metadata_event_count"] == 1
    assert receipt["tls_metadata_event_count"] == 2
    assert receipt["tls_total_bytes"] == 320
    assert receipt["capabilities"]["live_capture_capable"] is False
    assert receipt["capabilities"]["positive_attribution_granted"] is False

    # Report package mismatch fails closed.
    wrong_pkg = _report(package_name="com.other.pkg", meta={"online": False})
    rejected = merge_ebpf_events(wrong_pkg, ebpf_file, provenance=prov)
    assert rejected["status"] == "rejected"
    assert rejected["reason"] == "report_package_mismatch"
    assert wrong_pkg.endpoints == []

    # Report sample SHA mismatch fails closed.
    wrong_sha = _report(package_name=PKG, meta={"online": False, "sample_sha256": "b" * 64})
    rejected_sha = merge_ebpf_events(wrong_sha, ebpf_file, provenance=prov)
    assert rejected_sha["status"] == "rejected"
    assert rejected_sha["reason"] == "report_sample_sha256_mismatch"
    assert wrong_sha.endpoints == []

    # Unknown APK identity on report fails closed; modified-runtime with known identity is permitted (unidirectional stays review_only).
    unknown_id_report = _report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "capture_apk_identity": {"which": "unknown"},
        },
    )
    rejected_unknown = merge_ebpf_events(unknown_id_report, ebpf_file, provenance=prov)
    assert rejected_unknown["status"] == "rejected"
    assert rejected_unknown["reason"] == "report_apk_identity_not_original"

    mod_report = _report(
        package_name=PKG,
        meta={"online": False, "runtime_variant": "modified-runtime", "sample_sha256": SAMPLE_SHA},
    )
    res_mod = merge_ebpf_events(mod_report, ebpf_file, provenance=prov)
    assert res_mod["status"] == "review_only"
    assert mod_report.endpoints == []

    # merge_and_rerender offline seam: missing provenance fails closed; valid provenance records review-only receipt.
    out_dir = tmp_path / "out"
    r_missing = _report(package_name=PKG, meta={"online": False, "sample_sha256": SAMPLE_SHA})
    m_missing = merge_and_rerender(
        r_missing,
        [],
        str(out_dir),
        base="missing_prov",
        formats=["json"],
        ebpf_events_path=str(ebpf_file),
    )
    assert m_missing["ebpf_ingest_status"] == "rejected"
    assert r_missing.endpoints == []

    r_ok = _report(package_name=PKG, meta={"online": False, "sample_sha256": SAMPLE_SHA})
    m_ok = merge_and_rerender(
        r_ok,
        [],
        str(out_dir),
        base="ok_ebpf",
        formats=["json"],
        ebpf_events_path=str(ebpf_file),
        ebpf_provenance=prov,
    )
    assert m_ok["ebpf_ingest_status"] == "review_only"
    assert m_ok["ebpf_review_only"] is True
    assert m_ok["ebpf_merged"] == 0
    assert m_ok["ebpf_new_leads"] == 0
    assert m_ok["ebpf_target_events"] == 3
    assert r_ok.endpoints == []
    assert r_ok.leads == []
    assert r_ok.meta["runtime_ebpf_ingest"]["review_only"] is True
    assert (out_dir / "ok_ebpf.json").is_file()

    # Missing file on disk fails closed via ingest_ebpf_file.
    missing_res = ingest_ebpf_file(tmp_path / "does_not_exist.jsonl", prov)
    assert missing_res.status == "rejected"
    assert missing_res.reason == "ebpf_file_missing"


def test_merge_ebpf_events_modified_runtime_and_wrapper_sticky(tmp_path: Path) -> None:
    """PR-R5 红队 #1：merge_ebpf_events 必须让 modified-runtime 与 wrapper 身份粘滞，防止绕过 --strict-unmodified-closure。"""
    bidi_file = tmp_path / "mod_bidi.jsonl"
    raw = _jsonl([
        _socket_record(local_port=45011, remote_ip="198.51.100.88", remote_port=443, uid=TARGET_UID),
        _tls_record("tls_write", local_port=45011, remote_ip="198.51.100.88", remote_port=443, byte_length=128),
        _tls_record("tls_read", local_port=45011, remote_ip="198.51.100.88", remote_port=443, ts=WIN_START + 13.0, byte_length=256),
    ])
    bidi_file.write_bytes(raw)
    # Existing complete capture_quality is capped downward to partial when modified-runtime eBPF merges
    # under strict_unmodified_closure=True, while failed/absent capture_quality is never elevated.
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": {
                "runtime_variant": "original-runtime",
                "dynamic_status": "complete",
                "channel_ready": True,
                "business_candidate_count": 1,
                "target_attributed_count": 1,
                "bidirectional_target_count": 1,
            },
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    prov_mod = _provenance(raw, runtime_variant="modified-runtime", apk_identity_which="wrapper")
    stats = merge_ebpf_events(report, bidi_file, provenance=prov_mod, strict_unmodified_closure=True)
    assert stats["status"] == "attributed"
    assert stats["closure_status_effect"] == "none"
    assert report.meta["runtime_variant"] == "modified-runtime"
    assert report.meta["capture_quality"]["runtime_variant"] == "modified-runtime"
    assert report.meta["capture_quality"]["capture_apk_identity_which"] == "wrapper"
    assert report.meta["capture_quality"]["dynamic_status"] == "partial"

    # Existing failed capture_quality stays failed and is never elevated to partial/complete.
    failed_report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_quality": {"runtime_variant": "original-runtime", "dynamic_status": "failed"},
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    merge_ebpf_events(failed_report, bidi_file, provenance=_provenance(raw))
    assert failed_report.meta["capture_quality"]["dynamic_status"] == "failed"

    # Report without capture_quality keeps sticky modified-runtime on runtime_variant and never gains capture_quality.
    report2 = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "modified-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    merge_ebpf_events(report2, bidi_file, provenance=_provenance(raw), strict_unmodified_closure=True)
    assert report2.meta["runtime_variant"] == "modified-runtime"
    assert "capture_quality" not in report2.meta

    # Multi-round sequence_rounds quality gate preserves sticky variant/identity and caps complete -> partial in strict mode.
    seq_report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": {
                "dynamic_status": "complete",
                "runtime_variant": "original-runtime",
                "capture_apk_identity_which": "original",
                "sequence_rounds": [
                    {
                        "kind": "baseline",
                        "status": "done",
                        "merge_status": "done",
                        "artifact_verified": True,
                        "package_matches": True,
                        "sample_sha256": SAMPLE_SHA,
                        "original_sample_sha256": SAMPLE_SHA,
                        "runtime_report_sha256": "b" * 64,
                        "runtime_variant": "original-runtime",
                        "identity_which": "original",
                        "quality_after_merge": {
                            "channel_ready": True,
                            "business_candidate_count": 1,
                            "target_attributed_count": 1,
                            "bidirectional_target_count": 1,
                            "runtime_variant": "original-runtime",
                            "capture_apk_identity_which": "original",
                        },
                    }
                ],
            },
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    merge_ebpf_events(seq_report, bidi_file, provenance=prov_mod, strict_unmodified_closure=True)
    seq_q = seq_report.meta["capture_quality"]
    assert seq_q["runtime_variant"] == "modified-runtime"
    assert seq_q["capture_apk_identity_which"] == "wrapper"
    assert seq_q["dynamic_status"] == "partial"

    from fxapk.core.closure import evaluate_capture_quality

    re_eval = evaluate_capture_quality(seq_q, strict_unmodified_closure=True)
    assert re_eval["dynamic_status"] == "partial"
    assert re_eval["runtime_variant"] == "modified-runtime"
    assert re_eval["capture_apk_identity_which"] in ("wrapper", "unknown")

    # Existing capture_quality counts and channel_ready must not be inflated when re-evaluating.
    no_inflate_report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_quality": {
                "runtime_variant": "original-runtime",
                "dynamic_status": "partial",
                "channel_ready": False,
                "mitm_channel_ok": True,
                "business_candidate_count": 0,
                "endpoint_total": 2,
            },
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    merge_ebpf_events(no_inflate_report, bidi_file, provenance=_provenance(raw))
    ni_q = no_inflate_report.meta["capture_quality"]
    assert ni_q["channel_ready"] is False
    assert ni_q["business_candidate_count"] == 0
    assert ni_q["dynamic_status"] == "partial"


def test_merge_ebpf_sticky_round_bounds_only_touch_current_sample(tmp_path: Path) -> None:
    """A18 回归：粘滞身份改写 sequence_rounds/capture_rounds 时，只改属于当前样本的轮次，历史轮次保持原样。"""
    bidi_file = tmp_path / "mod_scope.jsonl"
    raw = _jsonl([
        _socket_record(local_port=45012, remote_ip="198.51.100.89", remote_port=443, uid=TARGET_UID),
        _tls_record("tls_write", local_port=45012, remote_ip="198.51.100.89", remote_port=443, byte_length=128),
        _tls_record("tls_read", local_port=45012, remote_ip="198.51.100.89", remote_port=443, ts=WIN_START + 13.0, byte_length=256),
    ])
    bidi_file.write_bytes(raw)

    def _round_row(sample_sha: str | None, *, kind: str) -> dict[str, Any]:
        row: dict[str, Any] = {
            "kind": kind,
            "status": "done",
            "merge_status": "done",
            "artifact_verified": True,
            "package_matches": True,
            "runtime_report_sha256": "b" * 64,
            "runtime_variant": "original-runtime",
            "identity_which": "original",
            "quality_after_merge": {
                "channel_ready": True,
                "business_candidate_count": 1,
                "target_attributed_count": 1,
                "bidirectional_target_count": 1,
                "runtime_variant": "original-runtime",
                "capture_apk_identity_which": "original",
            },
        }
        if sample_sha is not None:
            row["sample_sha256"] = sample_sha
            row["original_sample_sha256"] = sample_sha
        return row

    other_sha = "c" * 64
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": {
                "dynamic_status": "complete",
                "runtime_variant": "original-runtime",
                "capture_apk_identity_which": "original",
                "sequence_rounds": [
                    _round_row(SAMPLE_SHA, kind="baseline"),
                    _round_row(other_sha, kind="historical-other-sample"),
                    _round_row(None, kind="historical-no-sample"),
                ],
            },
            "capture_rounds": [
                _round_row(SAMPLE_SHA, kind="current"),
                _round_row(other_sha, kind="historical-other-sample"),
                _round_row(None, kind="historical-no-sample"),
            ],
        },
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    prov_mod = _provenance(raw, runtime_variant="modified-runtime", apk_identity_which="wrapper")
    merge_ebpf_events(report, bidi_file, provenance=prov_mod, strict_unmodified_closure=True)

    # A18：历史轮次原始记录绝不改写；粘滞约束只落在报告级字段，并由闭环重算按当前样本施加。
    seq_rows = report.meta["capture_quality"]["sequence_rounds"]
    round_rows = report.meta["capture_rounds"]
    for preserved in (*seq_rows, *round_rows):
        assert preserved["runtime_variant"] == "original-runtime"
        assert preserved["identity_which"] == "original"
        assert preserved["quality_after_merge"]["runtime_variant"] == "original-runtime"
        assert preserved["quality_after_merge"]["capture_apk_identity_which"] == "original"

    from fxapk.core.closure import evaluate_capture_quality
    from fxapk.core.closure.gates import _capture_meta

    q = report.meta["capture_quality"]
    assert q["runtime_variant"] == "modified-runtime"
    assert q["capture_apk_identity_which"] == "wrapper"
    assert q["dynamic_status"] == "partial"
    re_eval = evaluate_capture_quality(q, strict_unmodified_closure=True)
    assert re_eval["dynamic_status"] == "partial"
    assert re_eval["runtime_variant"] == "modified-runtime"
    assert re_eval["capture_apk_identity_which"] in ("wrapper", "unknown")
    assert re_eval["proof_round_refs"] == []
    for meta in (q, _capture_meta(report)):
        ev = evaluate_capture_quality(meta, strict_unmodified_closure=True)
        assert ev["dynamic_status"] == "partial"
        assert ev["runtime_variant"] == "modified-runtime"
        assert ev["capture_apk_identity_which"] in ("wrapper", "unknown")
        # 外样本/无样本绑定轮次绝不能进入证明引用。
        assert ev["proof_round_refs"] == []


def test_ebpf_blocks_nat64_private_and_6to4_remote_ips() -> None:
    """PR-R5 红队 #7：屏蔽 NAT64 私网包装（RFC 6052/8215）与 6to4（RFC 3056）地址。"""
    import ipaddress

    nat64_priv = str(ipaddress.IPv6Address((0x0064_FF9B << 96) | int(ipaddress.IPv4Address("10.0.0.1"))))
    nat64_local = str(ipaddress.IPv6Address((0x0064_FF9B_0001 << 80) | 1))
    sixtofour_ip = str(ipaddress.IPv6Address((0x2002 << 112) | (int(ipaddress.IPv4Address("198.51.100.10")) << 80) | 1))
    for blocked_ip in (nat64_priv, nat64_local, sixtofour_ip):
        raw = _jsonl([
            _socket_record(proto="tcp6", local_ip="::1", local_port=45123, remote_ip=blocked_ip, remote_port=443),
            _tls_record("tls_write", proto="tcp6", local_ip="::1", local_port=45123, remote_ip=blocked_ip, remote_port=443, byte_length=64),
            _tls_record("tls_read", proto="tcp6", local_ip="::1", local_port=45123, remote_ip=blocked_ip, remote_port=443, ts=WIN_START + 13.0, byte_length=64),
        ])
        res = ingest_ebpf_bytes(raw, _provenance(raw))
        assert res.status == "review_only"
        assert res.eligible_for_attribution is False
        assert endpoints_from_ebpf(res) == []


def test_ebpf_filters_public_dns_and_intercept_ips_and_uses_scoped_evidence(tmp_path: Path) -> None:
    """B1-5: exclude public DNS 53 and known intercept IPs, keep unknown custom DNS 53, and route via scoped_evidence."""
    from fxapk.dynamic.capture_provenance import capture_scope
    from fxapk.network.fingerprints import KNOWN_INTERCEPT_IPS, PUBLIC_DNS_RESOLVERS

    dns_ip = sorted(PUBLIC_DNS_RESOLVERS)[0]
    intercept_ip = sorted(KNOWN_INTERCEPT_IPS)[0]
    for proto, rip, rport in (
        ("udp", dns_ip, 53),
        ("udp6", f"::ffff:{dns_ip}", 53),
        ("tcp", intercept_ip, 443),
    ):
        lip = "::1" if proto == "udp6" else "10.0.2.15"
        raw = _jsonl([
            _socket_record(proto=proto, local_ip=lip, local_port=45200, remote_ip=rip, remote_port=rport),
            _socket_record(event_type="socket_send", proto=proto, local_ip=lip, local_port=45200, remote_ip=rip, remote_port=rport, byte_length=64),
            _socket_record(event_type="socket_recv", proto=proto, local_ip=lip, local_port=45200, remote_ip=rip, remote_port=rport, ts=WIN_START + 13.0, byte_length=128),
        ])
        res = ingest_ebpf_bytes(raw, _provenance(raw))
        assert res.status == "review_only"
        assert res.eligible_for_attribution is False
        assert endpoints_from_ebpf(res) == []
        ebpf_file = tmp_path / f"excluded_{proto}_{rport}.jsonl"
        ebpf_file.write_bytes(raw)
        rep = Report(package_name=PKG, meta={"sample_sha256": SAMPLE_SHA}, leads=[], endpoints=[], findings=[], analyzer_status=[])
        pcap_remotes = [{"proto": proto[:3], "ip": rip, "port": rport, "connections": [{"local_port": 45200, "first_ts": WIN_START, "last_ts": WIN_START + 20.0}]}]
        st = merge_ebpf_events(rep, ebpf_file, provenance=_provenance(raw), pcap_remotes=pcap_remotes)
        assert st["pcap_ebpf_used"] is False
        assert st["closure_status_effect"] == "none"

    # Unknown custom DNS server on port 53 remains attributed as a non-public-resolver endpoint.
    custom_raw = _jsonl([
        _socket_record(proto="udp", local_port=45201, remote_ip="198.51.100.53", remote_port=53),
        _socket_record(event_type="socket_send", proto="udp", local_port=45201, remote_ip="198.51.100.53", remote_port=53, byte_length=64),
        _socket_record(event_type="socket_recv", proto="udp", local_port=45201, remote_ip="198.51.100.53", remote_port=53, ts=WIN_START + 13.0, byte_length=128),
    ])
    custom_res = ingest_ebpf_bytes(custom_raw, _provenance(custom_raw))
    assert custom_res.status == "attributed"
    assert custom_res.to_receipt()["closure_status_effect"] == "none"
    with capture_scope("round1", verified=False):
        eps = endpoints_from_ebpf(custom_res)
    assert len(eps) == 1
    assert eps[0].value == "198.51.100.53"
    ev = eps[0].evidences[0]
    assert ev.source == EBPF_RUNTIME_SOURCE
    assert EBPF_RUNTIME_SOURCE not in OBSERVED_CONTACT_SOURCES
    assert ev.location.startswith("round1::")
    assert not ev.location.startswith("round1::round1::")
    assert ev.observed_at == pytest.approx(WIN_START + 10.0)
    assert ev.provenance["artifact_sha256"] == hashlib.sha256(custom_raw).hexdigest()
    assert ev.provenance["artifact_kind"] == "ebpf_events"
    assert ev.locator == {"coordinate_system": "jsonl_line", "line_number": 1, "line_numbers": [1, 2, 3]}

    ns_res = ingest_ebpf_bytes(custom_raw, _provenance(custom_raw, evidence_namespace="round1"))
    with capture_scope("round1", verified=False):
        ns_eps = endpoints_from_ebpf(ns_res)
    assert len(ns_eps) == 1
    assert ns_eps[0].evidences[0].location.startswith("round1::")
    assert not ns_eps[0].evidences[0].location.startswith("round1::round1::")


def test_merge_ebpf_capture_rounds_without_capture_quality_still_sticky_and_bound(tmp_path: Path) -> None:
    """A18 回归：只有 capture_rounds 而无 capture_quality 时，粘滞约束仍传播且外样本轮次不被采信。"""
    from fxapk.core.closure import evaluate_capture_quality
    from fxapk.core.closure.gates import _capture_meta

    bidi_file = tmp_path / "rounds_only.jsonl"
    raw = _jsonl([
        _socket_record(local_port=45013, remote_ip="198.51.100.90", remote_port=443, uid=TARGET_UID),
        _tls_record("tls_write", local_port=45013, remote_ip="198.51.100.90", remote_port=443, byte_length=128),
        _tls_record("tls_read", local_port=45013, remote_ip="198.51.100.90", remote_port=443, ts=WIN_START + 13.0, byte_length=256),
    ])
    bidi_file.write_bytes(raw)
    foreign = "c" * 64

    def _row(sample: str) -> dict[str, Any]:
        return {
            "kind": "baseline", "status": "done", "merge_status": "done",
            "artifact_verified": True, "package_matches": True,
            "runtime_report_sha256": "b" * 64, "runtime_variant": "original-runtime",
            "identity_which": "original",
            "sample_sha256": sample, "original_sample_sha256": sample,
            "quality_after_merge": {
                "channel_ready": True, "business_candidate_count": 1,
                "target_attributed_count": 1, "bidirectional_target_count": 1,
                "runtime_variant": "original-runtime", "capture_apk_identity_which": "original",
            },
        }

    rows = [_row(SAMPLE_SHA), _row(foreign)]
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_rounds": rows,
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    prov_mod = _provenance(raw, runtime_variant="modified-runtime", apk_identity_which="wrapper")
    merge_ebpf_events(report, bidi_file, provenance=prov_mod, strict_unmodified_closure=True)
    assert "capture_quality" not in report.meta
    assert report.meta["runtime_variant"] == "modified-runtime"
    quality = evaluate_capture_quality(_capture_meta(report), strict_unmodified_closure=True)
    assert quality["dynamic_status"] == "partial"
    assert quality["runtime_variant"] == "modified-runtime"
    assert quality["capture_apk_identity_which"] in ("wrapper", "unknown")
    assert quality["proof_round_refs"] == []

def _bidi_round_row(sample: str) -> dict[str, Any]:
    return {
        "kind": "baseline", "status": "done", "merge_status": "done",
        "artifact_verified": True, "package_matches": True,
        "runtime_report_sha256": "b" * 64, "runtime_variant": "original-runtime",
        "identity_which": "original",
        "sample_sha256": sample, "original_sample_sha256": sample,
        "quality_after_merge": {
            "channel_ready": True, "business_candidate_count": 1,
            "target_attributed_count": 1, "bidirectional_target_count": 1,
            "runtime_variant": "original-runtime", "capture_apk_identity_which": "original",
        },
    }


def _bidi_events(tmp_path: Path, name: str, port: int) -> tuple[Path, bytes]:
    raw = _jsonl([
        _socket_record(local_port=port, remote_ip="198.51.100.91", remote_port=443, uid=TARGET_UID),
        _tls_record("tls_write", local_port=port, remote_ip="198.51.100.91", remote_port=443, byte_length=128),
        _tls_record("tls_read", local_port=port, remote_ip="198.51.100.91", remote_port=443, ts=WIN_START + 13.0, byte_length=256),
    ])
    path = tmp_path / name
    path.write_bytes(raw)
    return path, raw


def test_merge_ebpf_overwrites_stale_quality_sample_binding(tmp_path: Path) -> None:
    """A18：既有 capture_quality 自带的外样本哈希不得被保留；合并后绑定当前样本，外样本轮次不出证明引用。"""
    from fxapk.core.closure import evaluate_capture_quality

    path, raw = _bidi_events(tmp_path, "stale_binding.jsonl", 45014)
    foreign = "c" * 64
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": {
                "dynamic_status": "complete",
                "runtime_variant": "original-runtime",
                "capture_apk_identity_which": "original",
                "sample_sha256": foreign,
                "sequence_rounds": [_bidi_round_row(foreign)],
            },
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    merge_ebpf_events(report, path, provenance=_provenance(raw))
    quality = report.meta["capture_quality"]
    assert quality["sample_sha256"] == SAMPLE_SHA
    assert evaluate_capture_quality(quality)["proof_round_refs"] == []


def test_merge_ebpf_sticky_identity_survives_later_merges_without_capture_quality(tmp_path: Path) -> None:
    """A18：只有 capture_rounds 时，wrapper 粘滞身份不被后续 original 合并或被拒绝的合并冲掉，原始轮次行不被改写。"""
    from fxapk.core.closure import evaluate_capture_quality
    from fxapk.core.closure.gates import _capture_meta

    path, raw = _bidi_events(tmp_path, "sticky_chain.jsonl", 45015)
    rows = [_bidi_round_row(SAMPLE_SHA)]
    before = json.loads(json.dumps(rows))
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_rounds": rows,
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )

    def _check() -> None:
        assert _capture_meta(report)["sticky_capture_apk_identity_which"] in ("wrapper", "unknown")
        assert _capture_meta(report)["sticky_runtime_variant"] == "modified-runtime"
        quality = evaluate_capture_quality(_capture_meta(report), strict_unmodified_closure=True)
        assert quality["capture_apk_identity_which"] in ("wrapper", "unknown")
        assert quality["dynamic_status"] == "partial"
        assert quality["proof_round_refs"] == []
        assert report.meta["capture_rounds"] == before

    merge_ebpf_events(
        report, path,
        provenance=_provenance(raw, runtime_variant="modified-runtime", apk_identity_which="wrapper"),
        strict_unmodified_closure=True,
    )
    _check()
    merge_ebpf_events(report, path, provenance=_provenance(raw), strict_unmodified_closure=True)
    _check()
    rejected = merge_ebpf_events(
        report, path, provenance=_provenance(raw, sample_sha256="d" * 64), strict_unmodified_closure=True
    )
    assert rejected["status"] == "rejected"
    assert report.meta["runtime_ebpf_ingest"]["status"] == "rejected"
    _check()

def test_merge_ebpf_partial_quality_drops_stale_foreign_proof_refs(tmp_path: Path) -> None:
    """A18：既有 partial 质量的证明引用指向外样本轮次时，合并后引用按当前样本重算，不再保留旧引用。"""
    path, raw = _bidi_events(tmp_path, "stale_refs.jsonl", 45016)
    foreign = "c" * 64
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": {
                "dynamic_status": "partial",
                "runtime_variant": "original-runtime",
                "capture_apk_identity_which": "original",
                "sample_sha256": foreign,
                "sequence_rounds": [_bidi_round_row(foreign)],
                "proof_round_refs": ["round-1"],
                "incomplete_round_refs": [],
            },
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    merge_ebpf_events(report, path, provenance=_provenance(raw))
    quality = report.meta["capture_quality"]
    assert quality["dynamic_status"] == "partial"
    assert quality["proof_round_refs"] == []
    assert quality["incomplete_round_refs"] == ["round-1"]


def test_runtime_capture_quality_path_honours_sticky_receipt_and_strictest_values() -> None:
    from fxapk.core.closure import evaluate_capture_quality
    from fxapk.core.closure.gates import _capture_meta

    report = Report(
        package_name=PKG,
        meta={
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "runtime_capture_quality": {
                "capture_apk_identity_which": "original",
                "runtime_variant": "original-runtime",
                "sequence_rounds": [_bidi_round_row(SAMPLE_SHA)],
            },
            "runtime_ebpf_ingest": {
                "provenance_verified": True,
                "sticky_capture_apk_identity_which": "wrapper",
                "sticky_runtime_variant": "modified-runtime",
            },
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    meta = _capture_meta(report)
    assert meta["sticky_capture_apk_identity_which"] == "wrapper"
    assert meta["sticky_runtime_variant"] == "modified-runtime"
    assert meta["runtime_variant"] == "original-runtime"
    assert meta["capture_apk_identity_which"] == "original"
    quality = evaluate_capture_quality(meta, strict_unmodified_closure=True)
    assert quality["proof_round_refs"] == []

    report.meta["runtime_ebpf_ingest"] = {
        "provenance_verified": False,
        "sticky_capture_apk_identity_which": "wrapper",
        "sticky_runtime_variant": "modified-runtime",
    }
    plain = _capture_meta(report)
    assert not [key for key in plain if key.startswith("sticky_")]
    assert evaluate_capture_quality(plain, strict_unmodified_closure=True)["proof_round_refs"] == ["round-1"]

def test_merge_ebpf_sticky_variant_is_recorded_in_receipt_and_quality(tmp_path: Path) -> None:
    """A18：modified-runtime 以显式粘滞键写入回执与质量字典，后续 original 合并与被拒合并都不冲掉。"""
    from fxapk.core.closure import evaluate_capture_quality
    from fxapk.core.closure.gates import _capture_meta

    path, raw = _bidi_events(tmp_path, "sticky_variant.jsonl", 45017)
    rows = [_bidi_round_row(SAMPLE_SHA)]
    before = json.loads(json.dumps(rows))
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": {
                "dynamic_status": "complete",
                "runtime_variant": "original-runtime",
                "capture_apk_identity_which": "original",
                "sequence_rounds": rows,
            },
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )

    def _check() -> None:
        meta = _capture_meta(report)
        quality = evaluate_capture_quality(meta, strict_unmodified_closure=True)
        assert quality["proof_round_refs"] == []
        assert report.meta["capture_quality"]["sequence_rounds"] == before

    merge_ebpf_events(
        report, path,
        provenance=_provenance(raw, runtime_variant="modified-runtime", apk_identity_which="wrapper"),
        strict_unmodified_closure=True,
    )
    assert report.meta["runtime_ebpf_ingest"]["sticky_runtime_variant"] == "modified-runtime"
    assert report.meta["capture_quality"]["sticky_runtime_variant"] == "modified-runtime"
    _check()
    merge_ebpf_events(report, path, provenance=_provenance(raw), strict_unmodified_closure=True)
    assert report.meta["runtime_ebpf_ingest"]["sticky_runtime_variant"] == "modified-runtime"
    _check()
    rejected = merge_ebpf_events(
        report, path, provenance=_provenance(raw, sample_sha256="d" * 64), strict_unmodified_closure=True
    )
    assert rejected["status"] == "rejected"
    assert report.meta["runtime_ebpf_ingest"]["sticky_runtime_variant"] == "modified-runtime"
    assert report.meta["runtime_ebpf_ingest"]["sticky_carried"] is True
    _check()

def test_merge_ebpf_never_widens_round_refs_when_evaluation_mode_differs(tmp_path: Path) -> None:
    """A18：既有质量按严格口径求出，本次以默认口径合并时，轮次引用不得被放宽。"""
    from fxapk.core.closure import evaluate_capture_quality

    path, raw = _bidi_events(tmp_path, "mode_mismatch.jsonl", 45018)
    baseline = _bidi_round_row(SAMPLE_SHA)
    bypass = _bidi_round_row(SAMPLE_SHA)
    bypass["kind"] = "bypass"
    bypass["runtime_variant"] = "modified-runtime"
    bypass["runtime_report_sha256"] = "c" * 64
    bypass["quality_after_merge"]["runtime_variant"] = "modified-runtime"
    stored = evaluate_capture_quality({"sequence_rounds": [baseline, bypass]}, strict_unmodified_closure=True)
    assert stored["dynamic_status"] == "partial"
    assert stored["proof_round_refs"] == ["round-1"]
    assert stored["incomplete_round_refs"] == ["round-2"]
    assert stored["sequence_business_evidence_status"] == "complete"
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": stored,
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw))
    assert stats["ebpf_endpoints"] >= 1
    quality = report.meta["capture_quality"]
    assert quality["dynamic_status"] == "partial"
    assert quality["proof_round_refs"] == ["round-1"]
    assert quality["incomplete_round_refs"] == ["round-2"]
    assert quality["sequence_business_evidence_status"] == "complete"

def _node_e_report(quality: dict[str, Any]) -> Report:
    return Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": quality,
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )


def test_merge_ebpf_empty_ref_intersection_downgrades_proof_dependent_status(tmp_path: Path) -> None:
    """A18：证明引用收紧为空后，依赖证明的 complete 同步降为 partial。"""
    path, raw = _bidi_events(tmp_path, "empty_intersection.jsonl", 45019)
    rounds = [_bidi_round_row("c" * 64)]
    bypass = _bidi_round_row(SAMPLE_SHA)
    bypass["kind"] = "bypass"
    bypass["runtime_variant"] = "modified-runtime"
    bypass["runtime_report_sha256"] = "c" * 64
    bypass["quality_after_merge"]["runtime_variant"] = "modified-runtime"
    rounds.append(bypass)
    base = {
        "runtime_variant": "original-runtime",
        "capture_apk_identity_which": "original",
        "sequence_rounds": rounds,
    }

    report = _node_e_report(dict(
        base, dynamic_status="partial", proof_round_refs=["round-1"], incomplete_round_refs=["round-2"],
        sequence_business_evidence_status="complete", sequence_collection_status="partial",
    ))
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw))
    assert stats["ebpf_endpoints"] >= 1
    quality = report.meta["capture_quality"]
    assert quality["proof_round_refs"] == []
    assert quality["incomplete_round_refs"] == ["round-1", "round-2"]
    assert quality["sequence_business_evidence_status"] == "partial"
    assert quality["dynamic_status"] == "partial"
    assert quality["sequence_collection_status"] == "partial"

    report2 = _node_e_report(dict(
        base, dynamic_status="complete", proof_round_refs=["round-1"], incomplete_round_refs=[],
        sequence_business_evidence_status="complete", sequence_collection_status="complete",
    ))
    stats2 = merge_ebpf_events(report2, path, provenance=_provenance(raw))
    assert stats2["ebpf_endpoints"] >= 1
    quality2 = report2.meta["capture_quality"]
    assert quality2["proof_round_refs"] == []
    assert quality2["incomplete_round_refs"] == ["round-1"]
    assert quality2["sequence_business_evidence_status"] == "partial"
    assert quality2["dynamic_status"] == "partial"
    assert quality2["sequence_collection_status"] == "partial"


def test_merge_ebpf_never_raises_sequence_collection_status(tmp_path: Path) -> None:
    """A18：sequence_collection_status 按等级只降不升，不会从 failed 被拔高到 partial。"""
    path, raw = _bidi_events(tmp_path, "collection_status.jsonl", 45020)
    incomplete = _bidi_round_row(SAMPLE_SHA)
    incomplete["runtime_report_sha256"] = "c" * 64
    incomplete["quality_after_merge"]["bidirectional_target_count"] = 0
    report = _node_e_report({
        "dynamic_status": "partial",
        "runtime_variant": "original-runtime",
        "capture_apk_identity_which": "original",
        "sequence_rounds": [_bidi_round_row(SAMPLE_SHA), incomplete],
        "sequence_collection_status": "failed",
    })
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw))
    assert stats["ebpf_endpoints"] >= 1
    assert report.meta["capture_quality"]["sequence_collection_status"] == "failed"

    report2 = _node_e_report({
        "dynamic_status": "partial",
        "runtime_variant": "original-runtime",
        "capture_apk_identity_which": "original",
        "sequence_rounds": [],
        "sequence_collection_status": "complete",
    })
    stats2 = merge_ebpf_events(report2, path, provenance=_provenance(raw))
    assert stats2["ebpf_endpoints"] >= 1
    assert report2.meta["capture_quality"]["sequence_collection_status"] == "failed"

def _round5_report(quality: dict[str, Any]) -> Report:
    return Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_quality": quality,
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )


def test_merge_ebpf_quality_sticky_markers_are_not_loosened_without_prior_receipt(tmp_path: Path) -> None:
    """A18：既有质量字典自带的粘滞键参与取严，没有旧回执时也不会被本次合并放宽。"""
    path, raw = _bidi_events(tmp_path, "quality_sticky.jsonl", 45021)
    base = {
        "dynamic_status": "partial",
        "runtime_variant": "original-runtime",
        "capture_apk_identity_which": "original",
        "sample_sha256": SAMPLE_SHA,
        "sequence_rounds": [_bidi_round_row(SAMPLE_SHA)],
    }
    report = _round5_report(dict(base, sticky_capture_apk_identity_which="unknown"))
    assert "runtime_ebpf_ingest" not in report.meta
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw, apk_identity_which="wrapper"))
    assert stats["ebpf_endpoints"] >= 1
    quality = report.meta["capture_quality"]
    assert quality["sticky_capture_apk_identity_which"] == "unknown"
    assert quality["capture_apk_identity_which"] == "unknown"
    assert report.meta["runtime_ebpf_ingest"]["sticky_capture_apk_identity_which"] == "unknown"

    report2 = _round5_report(dict(base, sticky_runtime_variant="modified-runtime"))
    stats2 = merge_ebpf_events(report2, path, provenance=_provenance(raw))
    assert stats2["ebpf_endpoints"] >= 1
    quality2 = report2.meta["capture_quality"]
    assert quality2["sticky_runtime_variant"] == "modified-runtime"
    assert quality2["runtime_variant"] == "modified-runtime"
    assert report2.meta["runtime_ebpf_ingest"]["sticky_runtime_variant"] == "modified-runtime"


@pytest.mark.parametrize("status_override", [None, "bogus"])
def test_merge_ebpf_tightens_refs_when_existing_dynamic_status_is_missing_or_invalid(
    tmp_path: Path, status_override: str | None
) -> None:
    path, raw = _bidi_events(tmp_path, f"status_{status_override}.jsonl", 45022)
    quality: dict[str, Any] = {
        "runtime_variant": "original-runtime",
        "capture_apk_identity_which": "original",
        "sample_sha256": "c" * 64,
        "sequence_rounds": [_bidi_round_row("c" * 64)],
        "proof_round_refs": ["round-1"],
        "incomplete_round_refs": [],
        "sequence_business_evidence_status": "complete",
    }
    if status_override is not None:
        quality["dynamic_status"] = status_override
    report = _round5_report(quality)
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw))
    assert stats["ebpf_endpoints"] >= 1
    merged = report.meta["capture_quality"]
    assert merged["proof_round_refs"] == []
    assert merged["incomplete_round_refs"] == ["round-1"]
    assert merged["sequence_business_evidence_status"] == "partial"
    if status_override is None:
        assert "dynamic_status" not in merged
    else:
        assert merged["dynamic_status"] == "bogus"


def test_merge_ebpf_invalid_sequence_drops_stale_proof_and_business_status(tmp_path: Path) -> None:
    path, raw = _bidi_events(tmp_path, "invalid_sequence.jsonl", 45023)
    report = _round5_report({
        "dynamic_status": "partial",
        "runtime_variant": "original-runtime",
        "capture_apk_identity_which": "original",
        "sequence_rounds": [],
        "proof_round_refs": ["round-1"],
        "incomplete_round_refs": [],
        "sequence_business_evidence_status": "complete",
        "sequence_collection_status": "complete",
    })
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw))
    assert stats["ebpf_endpoints"] >= 1
    merged = report.meta["capture_quality"]
    assert merged["proof_round_refs"] == []
    assert merged["sequence_business_evidence_status"] == "failed"
    assert merged["sequence_collection_status"] == "failed"
    assert merged["dynamic_status"] == "failed"

def test_merge_ebpf_clears_proof_refs_that_cannot_be_reverified(tmp_path: Path) -> None:
    """A18：质量字典带证明引用却没有可复核的序列时，引用清空且不借报告轮次改写质量。"""
    path, raw = _bidi_events(tmp_path, "unverifiable_refs.jsonl", 45024)
    foreign_row = _bidi_round_row("c" * 64)
    flat_quality = {
        **_bidi_round_row(SAMPLE_SHA)["quality_after_merge"],
        "dynamic_status": "complete",
        "proof_round_refs": ["round-1"],
        "sequence_business_evidence_status": "complete",
    }
    report = Report(
        package_name=PKG,
        meta={
            "online": False,
            "sample_sha256": SAMPLE_SHA,
            "runtime_variant": "original-runtime",
            "capture_apk_identity": {"which": "original", "original": {"sha256": SAMPLE_SHA}},
            "capture_rounds": [foreign_row],
            "capture_quality": flat_quality,
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[],
    )
    before_rounds = json.loads(json.dumps(report.meta["capture_rounds"]))
    stats = merge_ebpf_events(report, path, provenance=_provenance(raw))
    assert stats["ebpf_endpoints"] >= 1
    quality = report.meta["capture_quality"]
    assert quality["proof_round_refs"] == []
    assert quality["sequence_business_evidence_status"] == "partial"
    assert quality["dynamic_status"] == "partial"
    assert "sequence_rounds" not in quality
    assert report.meta["capture_rounds"] == before_rounds
