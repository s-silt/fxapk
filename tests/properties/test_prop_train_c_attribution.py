"""Bounded FX2 contract: shared CDN or inherited SDK context is never attribution."""
from __future__ import annotations

from dataclasses import replace
from importlib.resources import files

from hypothesis import given, settings, strategies as st

from fxapk.core.handoff_correlator import HandoffCorrelator, Observation


def _classify(contexts, bound=True, independent=True):
    archive = "a" * 64
    url = "https://fixture.invalid/route"
    page = Observation("gateway_response", url, "b" * 64, archive, "/page", True, True, "dedicated")
    app = replace(page, kind="decoded_config", pointer="/app",
                  evidence_sha256="c" * 64 if independent else page.evidence_sha256, bound=bound)
    web_rows, app_rows = [page], [app]
    for on_web, on_target, inherited in contexts:
        side = web_rows if on_web else app_rows
        marker = replace(page, kind="context", scope="inherited" if inherited else "shared",
                         url=url if on_target else "https://other.invalid/route")
        side.insert(0, marker)
    policy = files("fxapk").joinpath("rules", "handoff_correlator.v1.json")
    return HandoffCorrelator(str(policy)).correlate(web_rows, app_rows, archive)


@settings(max_examples=100, derandomize=True, deadline=None)
@given(st.lists(st.tuples(st.booleans(), st.booleans(), st.booleans()), max_size=8),
       st.booleans(), st.booleans())
def test_scoped_context_is_local_and_order_insensitive(contexts, bound, independent):
    results = _classify(contexts, bound, independent)
    assert results == _classify(reversed(contexts), bound, independent)
    assert bool(results) == (bound and independent and not any(row[1] for row in contexts))
    assert all(row["disposition"] == "infrastructure_lead" for row in results)
