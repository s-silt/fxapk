"""Prove the production FX2 gate cannot admit an excluded premise."""

from itertools import product

import pytest

from fxapk.core.handoff_correlator import eligible, scope_gate

z3 = pytest.importorskip("z3")


@pytest.mark.parametrize(
    ("predicate", "premises"),
    [
        (eligible, ("host", "port", "resource", "verified", "independent", "typed")),
        (scope_gate, ("complete", "bound", "dedicated", "clear_host")),
    ],
)
def test_fx2_gates_require_each_premise(predicate, premises):
    flags = tuple(z3.Bool(premise) for premise in premises)
    admitted = predicate(*flags, conjunction=lambda group: z3.And(*group))
    for flag in flags:
        solver = z3.Solver()
        solver.add(admitted, z3.Not(flag))
        assert solver.check() == z3.unsat, str(flag)

    for values in product((False, True), repeat=len(flags)):
        assert predicate(*values) is all(values)
