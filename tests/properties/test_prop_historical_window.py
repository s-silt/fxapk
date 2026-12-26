"""C3 时间窗判定的属性测试（七层补充 3.2）。"""

from __future__ import annotations

import pytest

from fxapk.core.closure.historical import window_scope
from fxapk.core.models import EvidenceScope

hypothesis = pytest.importorskip("hypothesis")
given, st = hypothesis.given, hypothesis.strategies

_T = st.one_of(st.none(), st.integers(min_value=0, max_value=2**40))


@given(_T, _T, _T, _T)
def test_case_evidence_iff_window_fully_covers_incident_after_registration(first, last, created, incident) -> None:
    scope, provenance = window_scope(first, last, created, incident)
    expected = (
        None not in (first, last, created, incident)
        and created <= first <= incident <= last
    )
    assert (scope is EvidenceScope.CASE_EVIDENCE) is expected
    assert provenance["window_covers_incident"] is expected


@given(_T, _T, _T)
def test_last_seen_only_records_are_always_batch_reference(last, created, incident) -> None:
    scope, _ = window_scope(None, last, created, incident)
    assert scope is EvidenceScope.BATCH_REFERENCE
