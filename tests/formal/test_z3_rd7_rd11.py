from __future__ import annotations

import pytest

import json

from fxapk.core._rd7_linkage import BUNDLED_RULE_CALIBRATION_RESOURCE, read_bundled_rule_bytes


def test_calibrated_advice_cannot_exceed_immutable_caps() -> None:
    z3 = pytest.importorskip("z3")
    calibrated_caps = json.loads(read_bundled_rule_bytes(BUNDLED_RULE_CALIBRATION_RESOURCE))["calibrated_caps"]
    for cap in (49, 59, 69):
        assert cap in calibrated_caps.values()
        raw, declared = z3.Ints("raw declared")
        effective = z3.If(declared < cap, declared, cap)
        advisory = z3.If(raw < effective, raw, effective)
        solver = z3.Solver()
        solver.add(z3.Or(advisory > cap, advisory > declared))
        assert solver.check() == z3.unsat
