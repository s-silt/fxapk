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


def test_letter_keeps_reference_time_and_verified_business_window_separate(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from fxapk import cli
    from fxapk.core.report_io import report_from_dict, write_report
    from fxapk.report.digest import build_digest
    from tests.test_runtime_links import captured

    data = captured(tmp_path)
    data["meta"].update(device_clock_skew_ms=1500, analysis_started_at="2036-11-09T00:00:00Z")
    path = tmp_path / "report.json"
    write_report(report_from_dict(data), path)
    before = path.read_bytes()
    result = CliRunner().invoke(cli.app, ["letters", str(path), "--out", str(tmp_path)])
    assert result.exit_code == 0, result.output
    draft, = [p for p in (tmp_path / "letters").glob("*.md") if p.name != "index.md"]
    section = draft.read_text("utf-8").split(OBSERVATION_WINDOW_HEADING)[1]
    assert "观测时间窗：未记录观测时间" in section
    assert "已核同连接双向业务窗口" in section and "round-1" in section and "original-runtime" in section
    assert "2026-11-09 07:59:57 至 2026-11-09 08:00:10（UTC+8）" in section
    assert "采集设备时钟偏移: 1500 ms" in section and "2036-" not in section
    assert path.read_bytes() == before
    assert "07:59:57" not in json.dumps(build_digest(data), ensure_ascii=False)

    data["leads"][0]["source_refs"][-1]["observed_at"] = 1794182398
    letter, = build_letters(data)
    assert "观测时间窗：2026-11-09 07:59:58 至 2026-11-09 07:59:58（UTC+8）" in letter["body_md"]
    assert "2026-11-09 07:59:57 至 2026-11-09 08:00:10（UTC+8）" in letter["body_md"]


def test_letter_uses_only_bound_connections_and_preserves_independent_sources(tmp_path: Path) -> None:
    from copy import deepcopy

    from tests.test_runtime_links import captured

    data = captured(tmp_path, "modified-runtime")
    lead, = data["leads"]
    static, contact = lead["source_refs"]
    lead["source_refs"] = [static] * 128 + [contact]
    contact["provenance"] = {"capture_source": "floor"}
    observation, = data["meta"]["runtime_observations"]
    flows = observation["runtime"]["review_flows"]
    flow, = flows
    flow["source"] = "floor"
    flows.extend([
        {**flow, "first_ts": 1794182395, "last_ts": 1794182408},
        {**flow, "first_ts": 1794182310, "source": "ecapture"},
        {**flow, "last_ts": 1794182450, "in_payload": False},
        {**flow, "last_ts": 1794182450, "out_payload": False},
    ])
    original = deepcopy(data)
    letter, = build_letters(data)
    text = letter["body_md"]
    assert data == original
    assert "采集设备时钟偏移: 未测量" in text and "modified-runtime" in text
    assert "07:59:57 至 2026-11-09 08:00:10" in text and "07:59:55 至 2026-11-09 08:00:08" in text
    assert "07:59:55 至 2026-11-09 08:00:10" not in text
    assert "07:58:30" not in text and "08:00:50" not in text
    flows.reverse()
    assert build_letters(data)[0]["body_md"] == text
    contact["location"] = "capture:" + "f" * 64 + "::pcap"
    remaining, = build_letters(data)
    assert "已核同连接双向业务窗口" not in remaining["body_md"]
    assert remaining["lead_review"]["claims"]["declaration"]
    assert remaining["lead_review"]["claims"]["draft_eligible"]


def test_letter_binds_untagged_pcap_only_to_a_confirmed_floor_only_round(tmp_path: Path) -> None:
    from tests.test_runtime_links import captured

    data = captured(tmp_path)
    observation, = data["meta"]["runtime_observations"]
    flow, = observation["runtime"]["review_flows"]
    flow["source"] = "floor"
    quality = data["meta"]["capture_rounds"][0]["quality_after_merge"]
    assert "已核同连接双向业务窗口" not in build_letters(data)[0]["body_md"]
    quality["floor_parse_status"] = "ok"
    letter, = build_letters(data)
    assert "07:59:57 至 2026-11-09 08:00:10" in letter["body_md"]
    quality["ecapture_parse_status"] = "ok"
    mixed, = build_letters(data)
    assert "已核同连接双向业务窗口" not in mixed["body_md"]
    assert mixed["lead_review"]["claims"]["draft_eligible"]
