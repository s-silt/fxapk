"""DEX 反混淆的墙钟预算只是兜底：方法数上限先封住工作量，机器慢几秒不丢结果。"""

from __future__ import annotations

import pytest

from fxapk.core import dex_string_deobf
from fxapk.core.dex_string_deobf import DeobfBudget, deobfuscate_dex_bytes
from tests.test_dex_deobf_coverage import _dex


def _three_second_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"t": 1000.0}
    real_cxor = dex_string_deobf._cxor

    def slow_cxor(data: bytes | bytearray, key: bytes, cap: int) -> bytes:
        out = real_cxor(data, key, cap)
        clock["t"] = 1003.0
        return out

    monkeypatch.setattr(dex_string_deobf, "_now", lambda: clock["t"])
    monkeypatch.setattr(dex_string_deobf, "_cxor", slow_cxor)


def test_default_wall_clock_budget_is_a_backstop() -> None:
    assert DeobfBudget().max_wall_sec == 10.0


def test_a_three_second_scan_completes_under_the_default_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = "https://first.example.test/a", "https://second.example.test/b"
    raw, _ = _dex([("a1", 3, first), ("b2", 3, second)])
    _three_second_scan(monkeypatch)
    budget = DeobfBudget()
    recs, stats = deobfuscate_dex_bytes(raw, budget=budget)
    assert {r.value for r in recs} == {first, second}
    assert stats["budget_exhausted"] is False
    assert budget.budget_exhausted is False
    assert stats["coverage_gaps"] == {}


def test_the_same_scan_trips_wall_clock_under_a_two_second_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = "https://first.example.test/a", "https://second.example.test/b"
    raw, _ = _dex([("a1", 3, first), ("b2", 3, second)])
    _three_second_scan(monkeypatch)
    recs, stats = deobfuscate_dex_bytes(raw, budget=DeobfBudget(max_wall_sec=2.0))
    assert [r.value for r in recs] == [first]
    assert stats["budget_exhausted"] is True
    assert "wall_clock" in stats["coverage_gaps"]["budget"]
