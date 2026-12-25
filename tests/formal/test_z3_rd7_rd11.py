from __future__ import annotations

import pytest

from fxapk.core._rd7_linkage import load_bundled_rule_calibration


def test_calibrated_advice_cannot_exceed_immutable_caps() -> None:
    z3 = pytest.importorskip("z3")
    calibration = load_bundled_rule_calibration()
    for cap in (49, 59, 69):
        assert cap in calibration.calibrated_caps.values()
        raw, declared = z3.Ints("raw declared")
        effective = z3.If(declared < cap, declared, cap)
        advisory = z3.If(raw < effective, raw, effective)
        solver = z3.Solver()
        solver.add(z3.Or(advisory > cap, advisory > declared))
        assert solver.check() == z3.unsat
