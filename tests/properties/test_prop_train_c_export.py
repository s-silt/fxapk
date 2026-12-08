"""Normal synthetic fields: private annotations must not change either public view."""
from __future__ import annotations

from collections.abc import Iterator
import importlib
from pathlib import Path
from types import ModuleType

import pytest

from fxapk.report.digest import build_digest

hypothesis = pytest.importorskip('hypothesis')
example, given, settings, st = hypothesis.example, hypothesis.given, hypothesis.settings, hypothesis.strategies

_SRC = Path(__file__).resolve().parents[2] / "plugins" / "fxapk-mcp" / "src"


@pytest.fixture(scope="module")
def projection() -> Iterator[ModuleType]:
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(_SRC))
        yield importlib.import_module("fxapk_mcp.projection")


@settings(max_examples=30, deadline=None, database=None)
@given(note=st.one_of(st.none(), st.booleans(), st.integers(-16, 16),
                      st.text(alphabet="abc xyz", max_size=257)),
       surface=st.sampled_from(("static", "unpacked", "future", "collection")))
@example(note="a" * 256, surface="future")
def test_unknown_annotations_do_not_change_digest_or_manifest_view(
    projection: ModuleType, note: object, surface: str,
) -> None:
    baseline = {"evidence_surface": surface}
    annotated = {**baseline, "local_review_note": note, "local_details": {"memo": note}}
    projected = projection.project_entry(annotated)
    assert projected == projection.project_entry(baseline)
    expected: dict[str, object] = {"case_count": 0, "case_count_exact": True}
    if surface in {"static", "unpacked"}:
        expected["evidence_surface"] = surface
    assert projected == expected

    assert build_digest({"meta": annotated, "leads": [], "local_archive_note": note}) == build_digest(
        {"meta": baseline, "leads": []}
    )
