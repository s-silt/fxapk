"""C4a：设备时钟偏移采集与合并、文书「观测时间窗与时钟校准」小节。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fxapk.core.models import Report
from fxapk.dynamic import capture, merge
from fxapk.report.letters import OBSERVATION_WINDOW_HEADING, build_letters


def _lead(*observed: object) -> dict:
    return {
        "category": "IP", "value": "192.0.2.10", "advice": "建议调证",
        "where_to_request": "腾讯云（待核）", "subject": "", "evidence_to_obtain": ["租户实名认证材料"],
        "source_refs": [{"source": "runtime-pcap", "location": "pcap", "evidence_id": f"ev-{i}",
                         "scope": "case_evidence", "observed_at": value} for i, value in enumerate(observed)],
    }


def _body(meta: dict, lead: dict) -> str:
    (letter,) = build_letters({"meta": meta, "endpoints": [], "leads": [lead]})
    return letter["body_md"]


def test_letter_renders_utc8_window_and_clock_skew() -> None:
    body = _body({"device_clock_skew_ms": -1250}, _lead(1767225600.9, 1767229200, None, True, float("nan"), float("inf"), -5, 253402300799, 10**30))
    section = body.split(OBSERVATION_WINDOW_HEADING, 1)[1]
    # 越界时间戳逐条丢弃，不影响其余时间；小节位于全部附录之后（文书末尾）。
    assert "- 观测时间窗：2026-01-01 08:00:00 至 2026-01-01 09:00:00（UTC+8）" in section
    assert "厂商调证受理参考" in body and "## " not in section.split("\n", 1)[1]
    assert "- 采集设备时钟偏移: -1250 ms" in section


def test_letter_marks_missing_observation_and_unmeasured_skew() -> None:
    section = _body({"device_clock_skew_ms": "12"}, _lead(None)).split(OBSERVATION_WINDOW_HEADING, 1)[1]
    assert "- 观测时间窗：未记录观测时间" in section
    assert "- 采集设备时钟偏移: 未测量" in section


@pytest.mark.parametrize(("output", "expected"), [
    ("1767225601500\n", 1500),
    ("1767225600\n", None),       # 设备 date 不支持毫秒
    ("17672256003N\n", None),
    (None, None),                 # adb 失败
])
def test_device_clock_skew_uses_round_trip_midpoint(monkeypatch: pytest.MonkeyPatch, output, expected) -> None:
    ticks = iter([1767225599_000 * 1_000_000, 1767225601_000 * 1_000_000])
    monkeypatch.setattr(capture.time, "time_ns", lambda: next(ticks))
    calls: list[list[str]] = []
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: calls.append(extra) or output)
    assert capture._device_clock_skew_ms("dev1") == expected
    assert calls == [["shell", "date", "+%s%3N"]]


def test_runtime_report_carries_skew_and_merge_copies_it(tmp_path: Path) -> None:
    path = capture._write_runtime_report("com.example.synthetic", tmp_path, [], device_clock_skew_ms=-42)
    assert json.loads(Path(path).read_text(encoding="utf-8"))["device_clock_skew_ms"] == -42
    report = Report(package_name="com.example.synthetic", meta={}, leads=[], endpoints=[], findings=[],
                    analyzer_status=[])
    assert merge.merge_device_clock_skew(report, path) == -42
    assert report.meta["device_clock_skew_ms"] == -42

    (tmp_path / "b").mkdir()
    absent = capture._write_runtime_report("com.example.synthetic", tmp_path / "b", [])
    assert "device_clock_skew_ms" not in json.loads(Path(absent).read_text(encoding="utf-8"))
    other = Report(package_name="x", meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[])
    assert merge.merge_device_clock_skew(other, absent) is None and "device_clock_skew_ms" not in other.meta


@pytest.mark.parametrize("bad", ["12", 1.5, True, None])
def test_merge_ignores_non_integer_skew(tmp_path: Path, bad: object) -> None:
    path = tmp_path / "runtime_report.json"
    path.write_text(json.dumps({"package_name": "x", "device_clock_skew_ms": bad}), encoding="utf-8")
    report = Report(package_name="x", meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[])
    assert merge.merge_device_clock_skew(report, str(path)) is None
    assert "device_clock_skew_ms" not in report.meta


def test_later_round_without_skew_clears_the_previous_value(tmp_path: Path) -> None:
    (tmp_path / "r1").mkdir()
    (tmp_path / "r2").mkdir()
    first = capture._write_runtime_report("x", tmp_path / "r1", [], device_clock_skew_ms=-250)
    second = capture._write_runtime_report("x", tmp_path / "r2", [])
    report = Report(package_name="x", meta={}, leads=[], endpoints=[], findings=[], analyzer_status=[])
    merge.merge_device_clock_skew(report, first)
    assert report.meta["device_clock_skew_ms"] == -250
    merge.merge_device_clock_skew(report, second)
    assert "device_clock_skew_ms" not in report.meta
