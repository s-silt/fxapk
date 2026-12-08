"""Boundary contracts for the read-only corpus projection."""

from __future__ import annotations

import hashlib
import importlib
from pathlib import Path

import pytest

_PLUGIN_SRC = Path(__file__).resolve().parents[1] / "plugins" / "fxapk-mcp" / "src"
_SAMPLE = hashlib.sha256(b"public projection fixture").hexdigest()
_PACKAGE = "com.example.fixture"
_JA4 = "t13d1516h2_0123456789ab_abcdef012345"


@pytest.fixture
def projection(monkeypatch):
    monkeypatch.syspath_prepend(str(_PLUGIN_SRC))
    return importlib.import_module("fxapk_mcp.projection")


def test_case_count_is_bounded_and_marks_lower_bound(projection, monkeypatch):
    monkeypatch.setattr(projection, "MAX_CASE_IDS_SCANNED", 3)
    cases = ["alpha", "alpha", "bravo", "outside"]
    assert projection.project_entry({"case_ids": cases}) == {
        "case_count": 2, "case_count_exact": False,
    }
    assert projection.project_entry({"case_ids": cases[:3]}) == {
        "case_count": 2, "case_count_exact": True,
    }
    assert cases == ["alpha", "alpha", "bravo", "outside"]


def test_only_allowlisted_fields_cross_boundary(projection):
    public = {
        "sample_sha256": _SAMPLE,
        "package_name": _PACKAGE,
        "evidence_surface": "static",
        "relation_status": "unknown",
        "repack_verdict": "self_built",
        "passive_ja4": [_JA4],
    }
    row = {**public, "case_ids": ["case alpha"], "path": "ordinary-local-label",
           "version_name": "unvalidated text", "notes": "plain fixture notes"}
    assert projection.project_entry(row) == {
        **public, "case_count": 1, "case_count_exact": True,
    }


def test_ja4_match_and_projection_use_same_bound(projection):
    limit = projection.MAX_PASSIVE_JA4_PER_ENTRY
    ordinary = {"package_name": _PACKAGE, "passive_ja4": [_JA4] * limit}
    oversized = {"package_name": _PACKAGE, "passive_ja4": [_JA4] * (limit + 1)}
    assert projection.corpus_match([ordinary, oversized], passive_ja4=_JA4) == {
        "status": "ok",
        "match_count": 1,
        "truncated": False,
        "entries_scanned": 2,
        "matches": [projection.project_entry(ordinary)],
    }
    assert "passive_ja4" not in projection.project_entry(oversized)
    assert projection.corpus_match([oversized], package_name=_PACKAGE)["match_count"] == 1
