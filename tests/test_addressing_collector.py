import hashlib
import json
from pathlib import Path

from tests.test_addressing_runtime import CONTEXT, events


def test_observer_events_are_archived_with_host_scope_and_exact_links(tmp_path):
    from fxapk.dynamic.addressing_events import AddressingEventCollector, verify_event_record
    collector = AddressingEventCollector(tmp_path, {**CONTEXT, "script_sha256": "b" * 64})
    for event in events():
        collector.on_message({"type": "send", "payload": {**event, "type": "fxapk-addressing-event-v1",
                                                          "sample_sha256": "c" * 64}}, None)
    rows = collector.records()
    assert len(rows) == 2
    for row in rows:
        assert row["sample_sha256"] == CONTEXT["sample_sha256"]
        path = tmp_path / row["raw_record"]["stored_path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["raw_record"]["sha256"]
        assert verify_event_record(row, tmp_path)
    network = next(r for r in rows if r["kind"] == "network_argument")
    assert network["origin_event_id"] == "read-1" and network["origin_object_id"] == "obj-1"
    network["origin_event_id"] = "invented"
    assert not verify_event_record(network, tmp_path)
    path.write_bytes(b"changed")
    assert not verify_event_record(rows[-1], tmp_path)


def test_observer_missing_records_and_budget_exhaustion_fail_closed(tmp_path, monkeypatch):
    from fxapk.dynamic import addressing_events as ae
    assert not ae.verify_event_record(events()[0], tmp_path)
    monkeypatch.setattr(ae, "MAX_EVENTS", 1)
    collector = ae.AddressingEventCollector(tmp_path, CONTEXT)
    for event in events():
        collector.on_message({"type": "send", "payload": {**event, "type": "fxapk-addressing-event-v1"}}, None)
    assert collector.dropped == 1 and len(collector.records()) == 1
    assert "observer_event_budget_exceeded" in collector.records()[0]["capture_gaps"]
    assert not ae.verify_event_record(collector.records()[0], tmp_path)


def test_runtime_report_persists_explicit_event_channel(tmp_path):
    from fxapk.dynamic.capture import _write_runtime_report
    path = _write_runtime_report("test.example.app", tmp_path, [], addressing_events=events(), capture_context=CONTEXT)
    assert {r["event_id"] for r in json.loads(Path(path).read_text())["addressing_events"]} == {"read-1", "call-1"}
    assert json.loads(Path(path).read_text())["capture_context"]["sample_sha256"] == CONTEXT["sample_sha256"]


def test_process_scope_requires_observed_identity(monkeypatch):
    from fxapk.dynamic.capture import _addressing_context
    from fxapk.dynamic import recovery
    monkeypatch.setattr(recovery, "_identity", lambda *a: {"start_ticks": "12345"})
    scope = _addressing_context({"pid": 123, "package": "test.example.app"}, "test-device", modified=False)
    assert scope["process_start"] == "12345" and scope["target_attributed"] is True
    def fail(*a): raise ValueError("process_changed")
    monkeypatch.setattr(recovery, "_identity", fail)
    scope = _addressing_context({"pid": 123, "package": "test.example.app"}, "test-device", modified=True)
    assert scope["process_start"] is None and scope["target_attributed"] is False
    assert scope["runtime_variant"] == "modified-runtime"


def test_frida_device_serial_validates_usb_handle():
    from types import SimpleNamespace
    from fxapk.dynamic.capture import _frida_device_serial

    assert _frida_device_serial(SimpleNamespace(type="usb", id="emulator-5554")) == "emulator-5554"
    assert _frida_device_serial(SimpleNamespace(type="local", id="local")) is None
    assert _frida_device_serial(SimpleNamespace(type="usb", id="bad serial")) is None
    assert _frida_device_serial(SimpleNamespace(type="usb", id="a" * 129)) is None


def _addressing_message(index: int) -> dict:
    return {"type": "send", "payload": {
        "type": "fxapk-addressing-event-v1", "event_id": f"ev-{index:04d}", "kind": "network_argument",
        "observed_at": f"2026-11-09T00:00:{index % 60:02d}Z", "sequence": index,
        "host": f"h{(index * 37) % 101:03d}.example.test", "port": 443, "protocol": "https"}}


def _expected_rows(messages, context, *, gapped=False):
    from fxapk.dynamic.addressing_events import _EVENT_KEYS
    rows = []
    for message in messages:
        payload = message["payload"]
        raw = json.dumps({"payload": payload, "context": context}, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()
        sha = hashlib.sha256(raw).hexdigest()
        rows.append({**{k: payload[k] for k in _EVENT_KEYS if k in payload}, **context,
                     "raw_record": {"stored_path": f"addressing_events/{sha}.json", "sha256": sha},
                     "capture_gaps": ["observer_event_budget_exceeded"] if gapped else []})
    return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True))


class _AppendOnly:
    """采集回调期允许对会话表与行表做的全部操作：取长度、读末位、追加；遍历、切片、删改、整表拷贝一律失败。"""

    def __init__(self) -> None:
        self.items: list = []

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, index):
        assert index == -1, f"callback read position {index!r}"
        return self.items[-1]

    def __deepcopy__(self, memo):
        raise AssertionError("callback copied the whole table")

    def append(self, item) -> None:
        self.items.append(item)


def test_callback_only_appends_and_sorting_happens_once_at_the_end(tmp_path, monkeypatch):
    """采集回调期对会话表与行表只取长度、读末位、追加：上一个会话留下的行不清不动，单条消息的工作量恒定；快照与排序只在收尾发生，排序恰好一次。"""
    from types import SimpleNamespace
    from fxapk.dynamic import addressing_events as ae

    earlier_context = {**CONTEXT, "capture_ref": "earlier-session"}
    earlier_messages = [_addressing_message(index) for index in (12, 10, 11)]
    registry = _AppendOnly()
    earlier = ae.AddressingEventCollector(tmp_path, earlier_context, sessions=registry)
    for message in earlier_messages:
        earlier.on_message(message, None)
    assert registry.items == [earlier]

    calls = {"dumps": 0, "deepcopy": 0, "sorted": 0}
    real_deepcopy, real_sorted = ae.deepcopy, sorted

    def _dumps(*args, **kwargs):
        calls["dumps"] += 1
        return json.dumps(*args, **kwargs)

    def _deepcopy(value):
        calls["deepcopy"] += 1
        return real_deepcopy(value)

    def _sorted(*args, **kwargs):
        calls["sorted"] += 1
        return real_sorted(*args, **kwargs)

    monkeypatch.setattr(ae, "json", SimpleNamespace(dumps=_dumps, loads=json.loads))
    monkeypatch.setattr(ae, "deepcopy", _deepcopy)
    monkeypatch.setattr(ae, "sorted", _sorted, raising=False)

    collector = ae.AddressingEventCollector(tmp_path, CONTEXT, sessions=registry)
    table = collector._rows = _AppendOnly()
    messages = [_addressing_message(index) for index in (5, 2, 9, 0, 7, 3, 8, 1, 6, 4)]
    unrelated = {"type": "send", "payload": {"type": "fxapk-config-body-v1"}}
    copies_per_event = sum(key in ae._EVENT_KEYS for key in messages[0]["payload"]) + 1
    for count, message in enumerate(messages, start=1):
        before = dict(calls)
        collector.on_message(message, None)
        collector.on_message(unrelated, None)
        assert (calls["dumps"] - before["dumps"], calls["deepcopy"] - before["deepcopy"]) == (1, copies_per_event)
        assert registry.items == [earlier, collector] and collector.dropped == 0
        assert len(table) == count and table.items[-1]["event_id"] == message["payload"]["event_id"]
    assert calls["sorted"] == 0

    collector._rows = table.items
    arrival = collector.snapshot()
    assert calls["sorted"] == 0
    assert [row["event_id"] for row in arrival] == [message["payload"]["event_id"] for message in messages]
    arrival[0]["host"] = "changed.example.test"
    assert collector.snapshot()[0]["host"] == messages[0]["payload"]["host"]
    assert collector.records() == _expected_rows(messages, CONTEXT)
    assert calls["sorted"] == 1
    assert earlier.records() == _expected_rows(earlier_messages, earlier_context)
    assert all(ae.verify_event_record(row, tmp_path) for row in collector.snapshot())


def test_dropped_event_only_counts_and_rows_are_marked_in_the_wrap_up_snapshot(tmp_path, monkeypatch):
    """出现被丢弃的事件时回调只计数，不遍历也不改写已有的行；缺口标记由收尾快照一次打给全部行（含丢弃之后新到的行）。"""
    from fxapk.dynamic import addressing_events as ae

    monkeypatch.setattr(ae, "MAX_EVENTS", 3)
    collector = ae.AddressingEventCollector(tmp_path, CONTEXT, sessions=_AppendOnly())
    table = collector._rows = _AppendOnly()
    messages = [_addressing_message(index) for index in (2, 0, 1)]
    for message in messages:
        collector.on_message(message, None)
    assert collector.dropped == 0 and len(table) == 3
    collector.on_message(_addressing_message(3), None)
    assert collector.dropped == 1 and len(table) == 3
    monkeypatch.setattr(ae, "MAX_EVENTS", 4)
    collector.on_message(_addressing_message(4), None)
    assert collector.dropped == 1 and len(table) == 4
    assert [row["capture_gaps"] for row in table.items] == [[], [], [], []]

    collector._rows = table.items
    arrival = collector.snapshot()
    assert [row["event_id"] for row in arrival] == ["ev-0002", "ev-0000", "ev-0001", "ev-0004"]
    assert all(row["capture_gaps"] == ["observer_event_budget_exceeded"] for row in arrival)
    assert [row["capture_gaps"] for row in table.items] == [[], [], [], []]
    assert collector.records() == _expected_rows([*messages, _addressing_message(4)], CONTEXT, gapped=True)
    assert not any(ae.verify_event_record(row, tmp_path) for row in arrival)


def test_capture_callback_registers_sessions_without_snapshot_or_sort(tmp_path, monkeypatch):
    """采集回调接线：回调期只登记会话并追加事件，不调用 snapshot() / records()；会话表末位始终是最近送达消息的会话，此前的会话仍留在表里；落盘时排序。"""
    import sys
    import types

    import pytest

    from fxapk.dynamic import capture
    from fxapk.dynamic.addressing_events import AddressingEventCollector

    scripts: list = []

    class _FakeScript:
        def __init__(self) -> None:
            self.handlers: list = []

        def on(self, name, callback) -> None:
            if name == "message":
                self.handlers.append(callback)

        def load(self) -> None:
            return None

    class _FakeSession:
        def create_script(self, source):
            scripts.append(_FakeScript())
            return scripts[-1]

        def detach(self) -> None:
            return None

    class _FakeDevice:
        def spawn(self, argv):
            return 4321

        def attach(self, pid):
            return _FakeSession()

        def resume(self, pid) -> None:
            return None

        def kill(self, pid) -> None:
            return None

    monkeypatch.setitem(sys.modules, "frida", types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice()))
    delivering = {"on": False}
    real_snapshot = AddressingEventCollector.snapshot

    def _snapshot(self):
        assert not delivering["on"], "snapshot() must not run inside the capture callback"
        return real_snapshot(self)

    monkeypatch.setattr(AddressingEventCollector, "snapshot", _snapshot)
    monkeypatch.setattr(
        AddressingEventCollector, "records",
        lambda self: pytest.fail("records() must not be used by capture"),
    )
    sessions: list = []

    def _start():
        session, script = capture._start_frida_session(
            "com.test.app", [], selected_hooks=("config_body",), config_body_sink=[],
            config_body_directory=tmp_path, addressing_event_sink=sessions,
        )
        assert session is not None and script is scripts[-1]
        return script

    def _deliver(script, message) -> None:
        delivering["on"] = True
        try:
            for handler in script.handlers:
                handler(message, None)
        finally:
            delivering["on"] = False

    first = _start()
    assert sessions == []
    for index in (3, 1, 2):
        _deliver(first, _addressing_message(index))
    assert len(sessions) == 1
    first_session = sessions[0]
    assert [row["event_id"] for row in first_session.snapshot()] == ["ev-0003", "ev-0001", "ev-0002"]

    second = _start()
    assert sessions == [first_session]
    for index in (7, 5, 6):
        _deliver(second, _addressing_message(index))
    assert len(sessions) == 2 and sessions[0] is first_session
    second_session = sessions[-1]
    latest = second_session.snapshot()
    assert [row["event_id"] for row in latest] == ["ev-0007", "ev-0005", "ev-0006"]
    assert len({row["capture_ref"] for row in latest}) == 1
    assert latest[0]["capture_ref"] != first_session.snapshot()[0]["capture_ref"]
    assert [row["event_id"] for row in first_session.snapshot()] == ["ev-0003", "ev-0001", "ev-0002"]

    _deliver(first, _addressing_message(4))
    assert len(sessions) == 3 and sessions[-1] is first_session
    _deliver(second, {"type": "send", "payload": {"type": "fxapk-other-v1"}})
    assert len(sessions) == 4 and sessions[-1] is second_session

    path = capture._write_runtime_report(
        "com.test.app", tmp_path, [], addressing_events=sessions[-1].snapshot(), capture_context=CONTEXT,
    )
    persisted = json.loads(Path(path).read_text(encoding="utf-8"))["addressing_events"]
    assert [row["event_id"] for row in persisted] == ["ev-0005", "ev-0006", "ev-0007"]
    assert persisted == sorted(latest, key=lambda r: json.dumps(r, sort_keys=True))


def test_capture_run_reports_the_session_that_delivered_last(tmp_path, monkeypatch):
    """抓包收尾：取会话表末位会话的快照写进 runtime_report.json（落盘时排序一次）；没有会话送达过消息时写空表。"""
    import pytest

    from fxapk.dynamic import capture
    from fxapk.dynamic.addressing_events import AddressingEventCollector
    from tests.test_capture import _FakeProc, _set_capabilities, _stub_orchestration

    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(
        AddressingEventCollector, "records",
        lambda self: pytest.fail("records() must not be used by capture"),
    )
    plan: list = [("first-session", (3, 1)), ("second-session", (7, 5, 6))]

    def _fake_session(package, sink, *sinks, **frida_kw):
        for label, indexes in plan:
            collector = AddressingEventCollector(
                Path(frida_kw["config_body_directory"]), {**CONTEXT, "capture_ref": label},
                sessions=frida_kw["addressing_event_sink"],
            )
            for index in indexes:
                collector.on_message(_addressing_message(index), None)
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)

    def _run(name: str) -> list:
        out = tmp_path / name
        capture.run("com.test.app", out_dir=str(out), duration=1, selected_hooks=("config_body",))
        return json.loads((out / "runtime_report.json").read_text(encoding="utf-8"))["addressing_events"]

    rows = _run("two-sessions")
    assert [row["event_id"] for row in rows] == ["ev-0005", "ev-0006", "ev-0007"]
    assert {row["capture_ref"] for row in rows} == {"second-session"}

    plan.clear()
    assert _run("no-session") == []
