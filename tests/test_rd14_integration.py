"""Synthetic review-order integration; no network or device fixtures."""
from __future__ import annotations

from copy import deepcopy

import pytest

from fxapk.core import _rd14_triage, forensic
from fxapk.core.models import ADVICE_INVESTIGATE
from fxapk.report.digest import build_digest

_A = "jan.example"
_B = "feb.example"
_PROVIDER = "Synthetic Relay"


def _lead(value: str, *, scope: str = "case_evidence") -> dict:
    return {
        "category": "DOMAIN",
        "value": value,
        "advice": ADVICE_INVESTIGATE,
        "confidence": "HIGH",
        "source_refs": [{"source": "runtime-pcap", "scope": scope, "location": "synthetic"}],
    }


def _target(value: str) -> dict:
    return {
        "kind": "domain",
        "value": value,
        "status": "partial",
        "layers": {
            "runtime_evidence": {"status": "complete", "evidence": {
                "target_attributed": True, "variant": "original-runtime",
            }},
            "request_target": {"status": "complete", "evidence": {
                "provider": _PROVIDER, "evidence_fields": ["tenant identity"],
            }},
            "hosting_delivery": {"status": "complete", "evidence": {
                "provider": _PROVIDER, "category": "cloud", "role": "cloud_host",
                "matched_signals": ["synthetic-host-evidence"],
            }},
        },
        "actual_service_operator": {"status": "unknown", "evidence": {}},
    }


@pytest.fixture
def report(monkeypatch):
    monkeypatch.setattr(
        forensic, "classify_jurisdiction",
        lambda value, **_: forensic.JURIS_DOMESTIC if value == _B else forensic.JURIS_FOREIGN,
    )
    return {
        "meta": {
            "runtime_variant": "original-runtime",
            "closure": {"status": "partial", "targets": [_target(_A), _target(_B)]},
        },
        "leads": [_lead(_A), _lead(_B)],
    }


def _values(digest: dict) -> list[str]:
    return [lead["value"] for lead in digest["leads"]]


def test_digest_ranks_only_existing_rows_and_preserves_all_values(report, monkeypatch):
    original = deepcopy(report)
    ranked = build_digest(report, redact=False)
    assert _values(ranked) == [_B, _A]
    with monkeypatch.context() as patch:
        patch.setattr(_rd14_triage, "load_policy", lambda: None)
        baseline = build_digest(report, redact=False)
    assert _values(baseline) == [_A, _B]
    assert ranked["leads"] == list(reversed(baseline["leads"]))
    assert {k: v for k, v in ranked.items() if k != "leads"} == {
        k: v for k, v in baseline.items() if k != "leads"
    }
    assert report == original


@pytest.mark.parametrize("alter", ("different_port", "duplicates", "modified", "gap", "unbound", "forged", "modified_target", "unbound_target"))
def test_no_order_change_without_exact_qualified_current_evidence(report, alter):
    meta = report["meta"]
    targets = meta["closure"]["targets"]
    if alter == "different_port":
        targets[1]["value"] += ":8443"
    elif alter == "duplicates":
        targets.append(deepcopy(targets[1]))
    elif alter == "modified":
        meta["runtime_variant"] = "modified-runtime"
    elif alter == "gap":
        meta["native_content_truncated"] = 1
    elif alter == "unbound":
        report["leads"][1]["source_refs"] = []
    elif alter == "modified_target":
        targets[1]["layers"]["runtime_evidence"]["evidence"]["variant"] = "modified-runtime"
    elif alter == "unbound_target":
        targets[1]["layers"]["runtime_evidence"]["evidence"]["target_attributed"] = False
    elif alter == "forged":
        target = targets[1]
        target["layers"]["request_target"]["status"] = "unknown"
        target["review_priority"] = {"policy": "rd5.v1", "priority_score": 399999}
    assert _values(build_digest(report, redact=False)) == [_A, _B]


def test_policy_bytes_pinned_and_corruption_rejected():
    from importlib.resources import files

    raw = files("fxapk").joinpath("rules", _rd14_triage.POLICY).read_bytes()
    assert _rd14_triage._decode_policy(raw) == _rd14_triage.load_policy()
    with pytest.raises(ValueError, match="integrity"):
        _rd14_triage._decode_policy(raw[:-2] + b"  ")

@pytest.mark.parametrize("capture", [
    {"status": "partial", "bound_files": 1},
    {"truncated_files": 1},
    {"unloaded_files": 1},
    {"blocked_claims": ["web_capture_exhaustive"]},
])
def test_web_capture_gap_retains_original_order_and_coverage(report, capture):
    assert _values(build_digest(report, redact=False)) == [_B, _A]
    report["meta"]["web_capture_visibility"] = capture
    digest = build_digest(report, redact=False)
    assert _values(digest) == [_A, _B]
    assert digest["coverage"]["web_capture"] == {
        key: capture.get(key) for key in (
            "status", "bound_files", "truncated_files", "unloaded_files", "blocked_claims",
        )
    }
