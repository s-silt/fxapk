"""C3（七层补充 4）：历史解析隔离与时间窗规则的 Z3 证明，并核对实现与模型逐点一致。"""

from __future__ import annotations

import itertools

import pytest

from fxapk.core.closure.historical import window_covers_incident
from fxapk.core.closure.sources import _build_historical_resolution_targets
from fxapk.core.models import Endpoint

_CURRENT_KEYS = ("dns", "resolved_ip_enrichment", "resolved_ip_selection")


def _model(z3, first, last, created, incident, present):
    return z3.And(present, created <= first, first <= incident, incident <= last)


def test_case_evidence_requires_full_window_after_registration() -> None:
    z3 = pytest.importorskip("z3")
    first, last, created, incident = z3.Ints("first last created incident")
    present = z3.Bool("all_present")
    covers = _model(z3, first, last, created, incident, present)
    solver = z3.Solver()
    # 反例搜索：覆盖成立，但案发在区间外，或区间早于注册，或有时间缺失。
    solver.add(covers, z3.Or(incident < first, incident > last, first < created, z3.Not(present)))
    assert solver.check() == z3.unsat


def test_implementation_matches_model_on_every_boundary_point() -> None:
    z3 = pytest.importorskip("z3")
    domain = [None, 0, 1, 2, 3]
    for first, last, created, incident in itertools.product(domain, repeat=4):
        present = None not in (first, last, created, incident)
        if present:
            solver = z3.Solver()
            expected = solver.check(_model(z3, first, last, created, incident, True)) == z3.sat
        else:
            expected = False
        assert window_covers_incident(first, last, created, incident) is expected, (first, last, created, incident)


def test_history_never_writes_current_resolution_and_stays_partial() -> None:
    # 区间覆盖与否（first=0 覆盖、5 不覆盖）都不得改写当前解析字段，且历史目标恒 partial。
    for covers_first in (0, 5):
        ep = Endpoint(kind="domain", value="shop.evil-synthetic.test", enrichment={
            "rdap": {"created": 0},
            "dns": {"ips": ["1.0.0.1"]},
            "otx": {"passive_dns": [
                {"value": "8.8.8.8", "kind": "ip", "first_seen": covers_first, "last_seen": 10},
                {"value": "1.0.0.1", "kind": "ip", "first_seen": 0, "last_seen": 10},
            ]},
        })
        before = {key: ep.enrichment.get(key) for key in _CURRENT_KEYS}
        _build_historical_resolution_targets(ep, 3)
        assert {key: ep.enrichment.get(key) for key in _CURRENT_KEYS} == before
        targets = ep.enrichment["historical_resolution_targets"]["targets"]
        assert {t["closure_status"] for t in targets} == {"partial"}
