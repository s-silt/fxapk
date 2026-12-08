"""Proofs for the integer accounting model, not for the archive parser itself."""
import pytest

z3 = pytest.importorskip("z3")


def test_post_charge_cannot_restore_capacity_or_hide_overrun():
    cap, used, delta = z3.Ints("cap used delta")
    before = z3.If(used <= cap, cap - used, 0)
    charged = used + z3.If(delta > 0, delta, 0)
    after = z3.If(charged <= cap, cap - charged, 0)
    solver = z3.Solver()
    solver.add(cap >= 0, used >= 0)
    solver.add(z3.Or(after > before, charged < used, after < 0,
                     z3.And(used > cap, charged <= cap)))
    assert solver.check() == z3.unsat


def test_reserving_two_nonnegative_chunks_is_equivalent_to_reserving_the_sum():
    cap, used, a, b = z3.Ints("cap used a b")
    solver = z3.Solver()
    solver.add(used >= 0, cap >= used, a >= 0, b >= 0)
    two_grants = z3.And(a <= cap - used, b <= cap - (used + a))
    solver.add(two_grants != (a + b <= cap - used))
    assert solver.check() == z3.unsat
