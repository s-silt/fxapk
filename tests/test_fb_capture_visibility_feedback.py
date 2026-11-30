"""FB-C：窗口快照状态与 frida 就绪投影（纯 mock / 合成数据，无设备、无网络）。"""

from __future__ import annotations

from pathlib import Path

from fxapk.dynamic import capture, socket_attr
from fxapk.dynamic.socket_attr import SocketEntry, UidSockets


def _table(target_uid: int | None) -> UidSockets:
    entry = SocketEntry("tcp", "10.0.0.2", 40000, "192.0.2.10", 443, "established", 10123)
    return UidSockets(target_uid=target_uid, entries=[entry])


# --- socket 快照状态：unavailable ≠ no_target_match -------------------------


def test_snapshot_unavailable_when_no_parsable_file(tmp_path: Path) -> None:
    empty = tmp_path / "uid_sockets.txt"
    empty.write_text("", encoding="utf-8")
    table, names = socket_attr.load_socket_tables([empty, tmp_path / "missing.jsonl"])
    got = socket_attr.socket_snapshot_status(table, names, {})
    assert got["status"] == socket_attr.SNAPSHOT_UNAVAILABLE
    assert got["entries"] == 0 and got["target_app_matches"] == 0


def test_snapshot_valid_without_target_match_is_distinct() -> None:
    attr = {"tcp/192.0.2.10:443": {"attribution": "confirmed", "is_target_app": False}}
    got = socket_attr.socket_snapshot_status(_table(10999), ["uid_sockets.txt"], attr)
    assert got["status"] == socket_attr.SNAPSHOT_NO_TARGET_MATCH
    assert got["entries"] == 1 and got["target_uid"] == 10999


def test_snapshot_ambiguous_attribution_is_not_counted_as_match() -> None:
    attr = {"tcp/192.0.2.10:443": {"attribution": "ambiguous", "is_target_app": None}}
    got = socket_attr.socket_snapshot_status(_table(10123), ["s"], attr)
    assert got["status"] == socket_attr.SNAPSHOT_NO_TARGET_MATCH


def test_snapshot_target_match_only_from_existing_attribution() -> None:
    attr = {"tcp/192.0.2.10:443": {"attribution": "confirmed", "is_target_app": True}}
    got = socket_attr.socket_snapshot_status(_table(10123), ["s"], attr)
    assert got["status"] == socket_attr.SNAPSHOT_TARGET_MATCHED
    assert got["target_app_matches"] == 1


def test_snapshot_without_target_uid_is_unknown_not_no_match() -> None:
    got = socket_attr.socket_snapshot_status(_table(None), ["s"], {})
    assert got["status"] == socket_attr.SNAPSHOT_TARGET_UID_UNKNOWN

# --- PCAP 解析成败 × socket 快照终态（FB-C 复审修正） -------------------------


def _summary(parse_status: str = "ok") -> object:
    from fxapk.dynamic import pcap_ingest

    return pcap_ingest.PcapSummary(parse_status=parse_status)


def _no_match_snapshot() -> dict:
    return {
        "status": socket_attr.SNAPSHOT_NO_TARGET_MATCH,
        "sources": ["uid_sockets.txt"],
        "entries": 1,
        "target_uid": 10123,
        "target_app_matches": 0,
    }


def test_failed_pcap_parse_with_no_matches_is_unobserved_not_no_match() -> None:
    # 复审原案：UID 快照有效 + PCAP 解析失败（unparseable/truncated/resource_limit…）→
    # 空/部分 flows 不可断言零命中，必须降 target_match_unobserved。
    for status in ("unparseable", "truncated", "parse_error", "read_error", "resource_limit"):
        snap = _no_match_snapshot()
        capture._finalize_socket_snapshot_status(snap, _summary(status))
        assert snap["status"] == "target_match_unobserved", status
        assert snap["reason"] == f"pcap_parse_{status}"


def test_successful_empty_parse_preserves_no_target_match() -> None:
    # parse_status=ok（即便 flows 为空 = 真零流量）→ 负证据成立，no_target_match 保留。
    snap = _no_match_snapshot()
    capture._finalize_socket_snapshot_status(snap, _summary("ok"))
    assert snap["status"] == socket_attr.SNAPSHOT_NO_TARGET_MATCH
    assert "reason" not in snap


def test_partial_positive_survives_failed_parse() -> None:
    # 部分解析已回收到正向命中 → 解析失败不能抹掉正证据。
    snap = _no_match_snapshot()
    snap["status"] = socket_attr.SNAPSHOT_TARGET_MATCHED
    snap["target_app_matches"] = 1
    capture._finalize_socket_snapshot_status(snap, _summary("truncated"))
    assert snap["status"] == socket_attr.SNAPSHOT_TARGET_MATCHED
    assert "reason" not in snap


def test_no_pcap_input_is_unobserved() -> None:
    snap = _no_match_snapshot()
    capture._finalize_socket_snapshot_status(snap, None)
    assert snap["status"] == "target_match_unobserved"
    assert snap["reason"] == "no_attribution_input"


def test_attribution_failure_is_unobserved() -> None:
    snap = _no_match_snapshot()
    capture._finalize_socket_snapshot_status(snap, _summary("ok"), attribution_failed=True)
    assert snap["status"] == "target_match_unobserved"
    assert snap["reason"] == "attribution_error"


def test_parse_failure_reason_takes_priority_over_attribution_error() -> None:
    snap = _no_match_snapshot()
    capture._finalize_socket_snapshot_status(snap, _summary("parse_error"), attribution_failed=True)
    assert snap["reason"] == "pcap_parse_parse_error"


# --- frida 就绪投影：not_ready ≠ unobserved ---------------------------------

def _proj(
    *,
    frida_requested: bool = True,
    session_alive: bool = False,
    subprocess_started: bool = False,
    subprocess_exited: bool = False,
    retreated: bool = False,
    observed: bool = True,
) -> dict:
    return capture._frida_readiness_projection(
        frida_requested=frida_requested, version_match_ok=True, session_alive=session_alive,
        subprocess_started=subprocess_started, subprocess_exited=subprocess_exited,
        retreated=retreated, observed=observed,
    )


def test_readiness_not_requested_lists_no_layers() -> None:
    got = capture._finalize_frida_readiness(_proj(frida_requested=False), hook_status="none")
    assert got["status"] == "not_requested"
    assert got["affected_evidence_layers"] == []


def test_readiness_retreat_is_not_ready() -> None:
    got = capture._finalize_frida_readiness(_proj(retreated=True), hook_status="none")
    assert got["pre_window_status"] == "not_ready"
    assert got["status"] == "not_ready"
    assert got["affected_evidence_layers"] == ["function_level_call", "business_plaintext"]


def test_readiness_subprocess_exit_in_grace_is_not_ready() -> None:
    got = _proj(subprocess_started=True, subprocess_exited=True)
    assert got["pre_window_status"] == "not_ready"


def test_readiness_unmeasured_is_unobserved() -> None:
    got = capture._finalize_frida_readiness(_proj(observed=False), hook_status=None)
    assert got["pre_window_status"] == "unobserved"
    assert got["status"] == "unobserved"
    assert got["affected_evidence_layers"] == ["function_level_call", "business_plaintext"]


def test_readiness_alive_session_unconfirmed_hooks_is_unobserved() -> None:
    got = capture._finalize_frida_readiness(_proj(session_alive=True), hook_status="unconfirmed")
    assert got["pre_window_status"] == "session_alive"
    assert got["status"] == "unobserved"
    assert got["hook_ready_status"] == "unconfirmed"


def test_readiness_alive_session_confirmed_hooks_is_ready() -> None:
    got = capture._finalize_frida_readiness(_proj(session_alive=True), hook_status="confirmed")
    assert got["status"] == "ready"
    assert got["affected_evidence_layers"] == []


def test_window_diagnostic_round_trips_into_runtime_visibility() -> None:
    from fxapk.core import visibility

    frida = capture._finalize_frida_readiness(_proj(session_alive=True), hook_status="unconfirmed")
    snap = socket_attr.socket_snapshot_status(None, [], None)
    status, why = visibility._runtime_visibility(
        {"capture_signals": {"socket_snapshot": snap, "frida_readiness": frida, "note": "free text"}}
    )
    assert status == visibility.VIS_PARTIAL
    text = "".join(why)
    assert "socket_snapshot=unavailable" in text
    assert "frida=unobserved(pre_window=session_alive" in text
    assert "function_level_call,business_plaintext" in text
    assert "free text" not in text


_LAYERS = ["function_level_call", "business_plaintext"]


def test_pre_window_hook_readiness_is_distinct_from_process_alive() -> None:
    alive = capture._frida_readiness_projection(
        frida_requested=True, version_match_ok=True, session_alive=True, subprocess_started=False,
        subprocess_exited=False, retreated=False, pre_window_hook_status="unconfirmed",
    )
    assert alive["pre_window_status"] == "session_alive"
    assert alive["pre_window_hook_readiness"] == "unobserved"
    java_missing = capture._frida_readiness_projection(
        frida_requested=True, version_match_ok=True, session_alive=True, subprocess_started=False,
        subprocess_exited=False, retreated=False, pre_window_hook_status="java-unavailable",
    )
    assert java_missing["pre_window_hook_readiness"] == "not_ready"
    confirmed = capture._frida_readiness_projection(
        frida_requested=True, version_match_ok=True, session_alive=True, subprocess_started=False,
        subprocess_exited=False, retreated=False, pre_window_hook_status="confirmed",
    )
    assert confirmed["pre_window_hook_readiness"] == "confirmed"
    assert confirmed["pre_window_affected_evidence_layers"] == []


def test_late_hook_confirmation_keeps_pre_window_values_and_note() -> None:
    from fxapk.core import visibility

    pre = _proj(session_alive=True)
    got = capture._finalize_frida_readiness(pre, hook_status="confirmed")
    assert got["status"] == "ready" and got["affected_evidence_layers"] == []
    assert got["pre_window_status"] == "session_alive"
    assert got["pre_window_hook_readiness"] == "unobserved"
    assert got["pre_window_affected_evidence_layers"] == _LAYERS
    assert pre["pre_window_affected_evidence_layers"] == _LAYERS  # 收尾不改写早期投影
    _, why = visibility._runtime_visibility({"capture_signals": {"frida_readiness": got}})
    text = "".join(why)
    assert "frida=ready(pre_window=session_alive; pre_window_hook=unobserved" in text
    assert "pre_window_layers=function_level_call,business_plaintext" in text


def test_window_diagnostic_appends_without_replacing_complete_quality() -> None:
    from fxapk.core import visibility

    frida = capture._finalize_frida_readiness(_proj(retreated=True), hook_status="none")
    status, why = visibility._runtime_visibility({
        "capture_quality": {"dynamic_status": "complete"},
        "capture_signals": {"frida_readiness": frida},
    })
    assert status == visibility.VIS_COMPLETE
    assert why[0] == "运行时采集完整且有目标归因的业务候选"
    assert any("frida=not_ready" in w for w in why[1:])


def test_window_diagnostic_malformed_enum_fields_do_not_raise() -> None:
    from fxapk.core import visibility

    meta = {"capture_signals": {
        "socket_snapshot": {"status": {"x": 1}},
        "frida_readiness": {
            "status": ["not_ready"], "pre_window_status": {"a": 1}, "pre_window_hook_readiness": [],
            "pre_window_affected_evidence_layers": "function_level_call", "affected_evidence_layers": {"k": 1},
        },
    }}
    status, why = visibility._runtime_visibility(meta)
    assert status == visibility.VIS_PARTIAL
    assert not any("运行时窗口诊断" in w for w in why)
    meta["capture_signals"]["frida_readiness"]["status"] = "unobserved"
    _, why = visibility._runtime_visibility(meta)
    text = "".join(why)
    assert "frida=unobserved(pre_window=unknown; pre_window_hook=unknown; pre_window_layers=无; layers=无)" in text
