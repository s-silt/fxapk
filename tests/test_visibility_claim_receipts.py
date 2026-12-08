"""Regression coverage for rebuilding claims from saved receipts."""
from __future__ import annotations

import pytest

from fxapk.core import visibility


@pytest.mark.parametrize("observation", [None, {}, [], {"visibility": []}, {"visibility": "unrecognized"}])
def test_saved_malformed_observation_is_unassessed(observation: object) -> None:
    sources: dict[str, object] = {
        source: {"visibility": "complete"}
        for source in ("manifest", "dex", "java", "native", "resource")
    }
    assert visibility.reassess_claims({"sources": sources})["claims"]["static_endpoint_exhaustive"]["eligible"]
    if observation is None:
        del sources["dex"]
    else:
        sources["dex"] = observation

    result = visibility.reassess_derived({"sources": sources}, {})
    claim = result["claims"]["static_endpoint_exhaustive"]
    assert "static_endpoint_exhaustive" in result["blocked_claims"]
    assert not claim["eligible"]
    assert claim["unassessed_sources"] == ["dex"]
    assert claim["missing_sources"] == []
