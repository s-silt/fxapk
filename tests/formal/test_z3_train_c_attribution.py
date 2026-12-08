"""Finite production-table proof for the shared-context and independent receipt gates."""
from itertools import product

import pytest

from tests.properties.test_prop_train_c_attribution import _classify

z3 = pytest.importorskip("z3")


def test_production_acceptance_matches_scoped_receipt_contract():
    # Encode observed results from every assignment, rather than proving a copy
    # of the intended rule against itself. No endpoint is contacted.
    names = ("on_web", "on_target", "inherited", "bound", "independent")
    flags = [z3.Bool(name) for name in names]
    accepted = []
    for values in product((False, True), repeat=len(flags)):
        on_web, on_target, inherited, bound, independent = values
        rows = _classify([(on_web, on_target, inherited)], bound, independent)
        if rows:
            assert [row["disposition"] for row in rows] == ["infrastructure_lead"]
            accepted.append(z3.And(*(flag == bit for flag, bit in zip(flags, values, strict=True))))
    observed = z3.Or(*accepted)
    expected = z3.And(z3.Not(flags[1]), flags[3], flags[4])
    solver = z3.Solver()
    solver.add(observed != expected)
    assert solver.check() == z3.unsat
    solver = z3.Solver()
    solver.add(observed)
    assert solver.check() == z3.sat
