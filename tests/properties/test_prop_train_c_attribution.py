"""Bounded FX2 contract: shared CDN or inherited SDK context is never attribution."""
from __future__ import annotations

import pytest

from tests.train_c_attribution_fixtures import _classify

hypothesis = pytest.importorskip("hypothesis")
given, settings, st = hypothesis.given, hypothesis.settings, hypothesis.strategies


@settings(max_examples=100, derandomize=True, deadline=None)
@given(st.lists(st.tuples(st.booleans(), st.booleans(), st.booleans()), max_size=8),
       st.booleans(), st.booleans())
def test_scoped_context_is_local_and_order_insensitive(contexts, bound, independent):
    results = _classify(contexts, bound, independent)
    assert results == _classify(reversed(contexts), bound, independent)
    assert bool(results) == (bound and independent and not any(row[1] for row in contexts))
    assert all(row["disposition"] == "infrastructure_lead" for row in results)
