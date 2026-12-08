"""Exercise actual archive and decode accounting without constructing any archive."""
import pytest

from fxapk.config.decode import _BudgetTracker
from fxapk.config.models import DecodeBudget
from fxapk.core.fetch_intake import _ArchiveReadBudget

hypothesis = pytest.importorskip('hypothesis')
example, given, settings, st = hypothesis.example, hypothesis.given, hypothesis.settings, hypothesis.strategies


@settings(max_examples=64, deadline=None)
@given(st.integers(0, 32), st.lists(st.integers(-1, 16), min_size=1, max_size=16))
@example(4, [4, 0, 1, -1, 0])
@example(0, [0, 1])
def test_post_charge_records_actual_work_even_after_limit(cap, sizes):
    archive = _ArchiveReadBudget(max_members=2, max_bytes=cap)
    decoder = _BudgetTracker(DecodeBudget(max_work_bytes=cap))
    total = 0
    for size in sizes:
        prev = archive.remaining_bytes()
        total += max(0, size)
        assert archive.charge_bytes(size) == (total <= cap)
        assert decoder.charge_work(size) == (total <= cap)
        assert archive.attempted_bytes == decoder.work_bytes == total
        assert archive.remaining_bytes() == decoder.remaining_work() == max(0, cap - total)
        assert archive.remaining_bytes() <= prev
        assert archive.byte_budget_hit == decoder.exhausted == (total > cap)


@settings(max_examples=64, deadline=None)
@given(st.integers(0, 32), st.lists(st.integers(-1, 16), min_size=1, max_size=16))
@example(4, [5, 2, 2, 1, 0])
def test_failed_reservations_do_not_spend_accepted_output_or_work(cap, sizes):
    tracker = _BudgetTracker(DecodeBudget(max_blob_bytes=5, max_work_bytes=cap, max_output_bytes=cap))
    work_left = output_left = cap
    for size in sizes:
        reserve = 0 <= size <= work_left
        emit = 0 < size <= min(5, output_left)
        assert tracker.reserve_work(size) == reserve
        assert tracker.accept_output(size) == emit
        if reserve:
            work_left -= size
        if emit:
            output_left -= size
        assert tracker.remaining_work() == work_left
        assert tracker.remaining_output() == output_left
