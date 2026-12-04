"""Contract tests for the packaged R&D-5 review-only policy."""
from pathlib import Path

from pytest import MonkeyPatch

from fxapk.core import _rd5_actionability as rd5


def test_policy_ranks_review_cues_without_evidence_or_identity() -> None:
    lower = rd5.advisory_priority(jurisdiction=0, authenticated=False, hop_depth=1)
    higher = rd5.advisory_priority(jurisdiction=2, authenticated=True, hop_depth=1)
    assert lower is not None and higher is not None
    assert set(higher) == {"evidence_level", "policy", "priority_score"}
    assert higher["evidence_level"] == "heuristic_candidate"
    assert isinstance(higher["priority_score"], int)
    assert isinstance(lower["priority_score"], int)
    assert higher["priority_score"] > lower["priority_score"]


def test_modified_policy_abstains(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "actionability_policy.v1.json").write_text('{"weights": {}}', encoding="utf-8")
    rd5._weights.cache_clear()
    with monkeypatch.context() as ctx:
        ctx.setattr(rd5, "files", lambda _name: tmp_path)
        try:
            assert rd5.advisory_priority(jurisdiction=2, authenticated=True, hop_depth=0) is None
        finally:
            rd5._weights.cache_clear()

