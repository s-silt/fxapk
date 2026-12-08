from __future__ import annotations

import hashlib
import json

import pytest

from fxapk.core.models import AnalysisConfig
from fxapk.core.web_handoff import SCHEMA, coverage_summary, load_handoff, match_package_attachment
from fxapk.core.webctx import load_web_evidence

TOY = b"synthetic package marker only"
SHA = hashlib.sha256(TOY).hexdigest()


def _coverage() -> dict:
    return {
        "source_manifest": {"schema_version": "fxfetch.task-evidence.v2", "attachments": [{
            "kind": "package", "package_kind": "apk", "path": "attachments/public-toy.apk",
            "sha256": SHA, "size": len(TOY), "complete": True,
            "validation": {"status": "passed", "reason_code": None},
        }]},
        "attachments": {"count": 1, "bytes": len(TOY), "included_in_web_analysis": False,
                        "byte_integrity_verified": True},
    }


def _match(data: dict, *, digest: str = SHA, size: int = len(TOY), kind: str = "apk") -> dict:
    return match_package_attachment(data, source_sha256=digest, source_size=size, source_kind=kind)


def test_exact_offline_match_never_establishes_webapk_split_or_attribution() -> None:
    coverage = _coverage()
    coverage["source_manifest"]["attachments"][0].update(webapk_verified=True, split_set_verified=True)
    assert _match(coverage) == {
        "status": "producer_declared", "package_count": 1, "included_in_web_analysis": False,
        "local_attachment_identity": "matched", "package_kind": "apk",
        "webapk_verified": False, "split_set_verified": False, "target_app_attribution_verified": False,
    }


@pytest.mark.parametrize(("digest", "size", "kind"), [
    ("f" * 64, len(TOY), "apk"),
    (SHA.upper(), len(TOY), "apk"),
    (SHA, len(TOY) + 1, "apk"),
    (SHA, len(TOY), "ipa"),
    (SHA, len(TOY), "webapk"),
    (SHA, len(TOY), "split_apk"),
])
def test_exact_digest_size_and_base_kind_required(digest: str, size: int, kind: str) -> None:
    assert _match(_coverage(), digest=digest, size=size, kind=kind)["local_attachment_identity"] == "unknown"


@pytest.mark.parametrize("change", ["bool", "included", "integrity", "path", "alias", "duplicate", "format", "total"])
def test_malformed_sidecar_never_matches(change: str) -> None:
    coverage = _coverage()
    rows = coverage["source_manifest"]["attachments"]
    row = rows[0]
    total = coverage["attachments"]
    if change == "bool":
        total["count"] = True
    elif change == "included":
        total["included_in_web_analysis"] = True
    elif change == "integrity":
        total["byte_integrity_verified"] = False
    elif change == "path":
        row["path"] = "attachments/../toy.apk"
    elif change in ("alias", "duplicate"):
        second_path = "attachments/PUBLIC-TOY.APK" if change == "alias" else "attachments/distinct.apk"
        rows.append({**row, "path": second_path})
        total.update(count=2, bytes=2 * len(TOY))
    elif change == "format":
        row["package_kind"] = ["apk"]
    elif change == "total":
        total["bytes"] += 1
    result = _match(coverage)
    assert result["status"] == "invalid"
    assert result["local_attachment_identity"] == "unknown"
    assert "package_count" not in result


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("conflict", ["size", "format", "certificate", "certificate_size"])
def test_same_digest_contradictions_invalidate_entire_declaration(conflict: str, reverse: bool) -> None:
    coverage = _coverage()
    rows = coverage["source_manifest"]["attachments"]
    other = {**rows[0], "path": "attachments/second.bin"}
    if conflict == "size":
        other["size"] += 1
    elif conflict == "format":
        other["package_kind"] = "ipa"
    else:
        other["kind"] = "certificate"
        other.pop("package_kind")
        if conflict == "certificate_size":
            other["size"] += 1
    rows.append(other)
    if reverse:
        rows.reverse()
    coverage["attachments"].update(count=2, bytes=sum(row["size"] for row in rows))
    result = _match(coverage)
    assert result["status"] == "invalid"
    assert result["local_attachment_identity"] == "unknown"
    assert result["package_kind"] == "unknown"

def test_missing_or_unvalidated_declaration_remains_unknown() -> None:
    assert _match({})["status"] == "unknown"
    coverage = _coverage()
    coverage["source_manifest"]["schema_version"] = "fxfetch.task-evidence.v1"
    assert _match(coverage)["status"] == "unknown"
    coverage = _coverage()
    coverage["source_manifest"]["attachments"][0]["validation"] = {
        "status": "failed", "reason_code": "archive_invalid",
    }
    assert _match(coverage)["local_attachment_identity"] == "unknown"


def test_web_entry_projects_only_declarations_without_opening_or_analyzing_attachment(tmp_path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    raw = b"<p>synthetic</p>"
    (root / "page.html").write_bytes(raw)
    sidecar = tmp_path / "handoff.json"
    sidecar.write_text(json.dumps({
        "schema_version": SCHEMA,
        "files": [{"path": "page.html", "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                   "source": {}, "capture": {}}],
        "coverage": _coverage(),
    }), encoding="utf-8")
    ctx = load_web_evidence(root, AnalysisConfig(online=False))
    load_handoff(sidecar, ctx)
    assert not (tmp_path / "attachments").exists()
    summary = coverage_summary(ctx)
    assert summary["bound_files"] == 1
    assert summary["status"] == "partial"
    assert summary["attachment_handoff"] == {
        "status": "producer_declared", "package_count": 1, "included_in_web_analysis": False,
        "webapk_verified": False, "split_set_verified": False,
    }
