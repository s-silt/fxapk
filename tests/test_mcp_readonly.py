"""Read-only contract tests for the opt-in fxapk-mcp plugin.

Core tests import plugin modules directly from the repository tree via
``monkeypatch.syspath_prepend`` (never from the platform registry) and run
without the optional ``mcp`` SDK installed. The optional stdio integration test
exercises ``mcp.ClientSession`` + ``stdio_client`` against a child ``python -B``
process and skips only when the SDK is absent.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PLUGIN_SRC = _REPO_ROOT / "plugins" / "fxapk-mcp" / "src"

BENIGN_MARKER = "benign-synthetic-fixture-marker-9f4c2a1b"
ARBITRARY_PATH_MARKER = "/synthetic/non-exported/case-77/sample.apk"

ACTIVE_SHA = hashlib.sha256(b"fxapk-mcp-fixture-active-sample-v1").hexdigest()
QUARANTINED_SHA = hashlib.sha256(b"fxapk-mcp-fixture-quarantined-sample-v1").hexdigest()
TAMPERED_SHA = hashlib.sha256(b"fxapk-mcp-fixture-tampered-sample-v1").hexdigest()
SYNTHETIC_FLAGGED_SHA = hashlib.sha256(b"fxapk-mcp-fixture-synthetic-flagged-v1").hexdigest()
RULESET_DIGEST = hashlib.sha256(b"fxapk-mcp-fixture-ruleset-v1").hexdigest()

EVIDENCE_ID = hashlib.sha256(b"fxapk-mcp-fixture-evidence-known-1").hexdigest()[:16]
UNKNOWN_CODES_EVIDENCE_ID = hashlib.sha256(b"fxapk-mcp-fixture-evidence-unknown-2").hexdigest()[:16]
MISSING_EVIDENCE_ID = hashlib.sha256(b"fxapk-mcp-fixture-evidence-missing-3").hexdigest()[:16]

ACTIVE_PKG = "com.example.fixture.active"
QUARANTINED_PKG = "com.example.fixture.quarantined"
TAMPERED_PKG = "com.example.fixture.tampered"
SYNTHETIC_PKG = "com.example.fixture.synthetic"

ACTIVE_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
QUARANTINED_JA4 = "t12d1516h2_112233445566_aabbccddeeff"

EXPECTED_TOOLS = frozenset(
    {
        "corpus_match",
        "evidence_slice",
        "blocked_claims",
        "five_layer_attribution",
        "provider_roles",
    }
)


def _make_corpus_dir(tmp_path: Path, name: str = "corpus") -> Path:
    corpus_dir = tmp_path / name
    corpus_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(corpus_dir, 0o700)
    return corpus_dir


def _snapshot_tree(root: Path) -> dict[str, tuple[str, str | None]]:
    """Capture recursive directory entries and file byte SHA-256 digests under root."""
    snapshot: dict[str, tuple[str, str | None]] = {}
    if not root.exists():
        return snapshot
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for dname in dirnames:
            full = base / dname
            snapshot[full.relative_to(root).as_posix()] = ("dir", None)
        for fname in filenames:
            full = base / fname
            digest = hashlib.sha256(full.read_bytes()).hexdigest()
            snapshot[full.relative_to(root).as_posix()] = ("file", digest)
    return snapshot


def _assert_no_text_leaks(text: str, *, corpus_root: Path) -> None:
    for forbidden in (
        BENIGN_MARKER,
        ARBITRARY_PATH_MARKER,
        str(corpus_root),
        corpus_root.as_posix(),
        "Traceback",
    ):
        assert forbidden not in text, f"unexpected leak of {forbidden!r}"


def _assert_no_leaks(payload: object, *, corpus_root: Path) -> None:
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    _assert_no_text_leaks(serialized, corpus_root=corpus_root)


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    text = "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n"
    path.write_text(text, encoding="utf-8")


def _build_report_payload(sample_sha256: str) -> dict[str, Any]:
    return {
        "meta": {
            "sample_sha256": sample_sha256,
            "apk_path": ARBITRARY_PATH_MARKER,
            "raw_note": BENIGN_MARKER,
            "visibility": {
                "degraded": True,
                "sources": {
                    "dex": {"visibility": "stub_only", "reason": BENIGN_MARKER},
                    "manifest": {"visibility": "complete", "detail": ARBITRARY_PATH_MARKER},
                    "java": {"visibility": "timeout", "detail": BENIGN_MARKER},
                    "native": {"visibility": "complete"},
                    "resource": {"visibility": "partial"},
                    "runtime": {"visibility": "unavailable"},
                    f"custom-source-{BENIGN_MARKER}": {
                        "visibility": f"custom-vis-{BENIGN_MARKER}",
                    },
                },
                "blocked_claims": [
                    "static_endpoint_exhaustive",
                    "runtime_contact_observed",
                    f"unknown-claim-{BENIGN_MARKER}",
                ],
                "claims": {
                    "static_endpoint_exhaustive": {
                        "eligible": False,
                        "missing_sources": ["dex", f"bad-src-{BENIGN_MARKER}"],
                        "unassessed_sources": ["java", f"bad-unassessed-{BENIGN_MARKER}"],
                        "raw_note": BENIGN_MARKER,
                    },
                    "no_contact_harvesting": {
                        "eligible": True,
                        "missing_sources": [],
                        "unassessed_sources": [],
                    },
                    f"unknown-claim-{BENIGN_MARKER}": {
                        "eligible": False,
                        "missing_sources": ["dex"],
                        "unassessed_sources": [],
                    },
                },
            },
            "closure": {
                "targets": [
                    {
                        "kind": "domain",
                        "status": "partial",
                        "target": f"raw-host-{BENIGN_MARKER}.example",
                        "url": f"https://{BENIGN_MARKER}.example/path",
                        "ip": "198.51.100.42",
                        "layers": {
                            "runtime_evidence": {
                                "status": "complete",
                                "reason": BENIGN_MARKER,
                                "evidence": {"host": BENIGN_MARKER},
                            },
                            "resource_registration": {
                                "status": "partial",
                                "reason": ARBITRARY_PATH_MARKER,
                                "evidence": {"org": BENIGN_MARKER},
                            },
                            "bgp_announcement": {
                                "status": "failed",
                                "reason": BENIGN_MARKER,
                                "evidence": {"asn": "AS64512"},
                            },
                            "hosting_delivery": {
                                "status": "partial",
                                "evidence": {"provider_name": BENIGN_MARKER},
                            },
                            "request_target": {
                                "status": "complete",
                                "evidence": {
                                    "provider_role": "edge_delivery",
                                    "relationship_status": "supported_by_layer_evidence",
                                    "contact": BENIGN_MARKER,
                                },
                            },
                        },
                        "origin": {
                            "required": True,
                            "status": "missing",
                            "detail": BENIGN_MARKER,
                        },
                        "gaps": [
                            "origin",
                            "bgp_announcement",
                            f"unknown-gap-{BENIGN_MARKER}",
                        ],
                    }
                ]
            },
        },
        "leads": [
            {
                "value": f"https://{BENIGN_MARKER}.example/lead",
                "source_refs": [
                    {
                        "evidence_id": EVIDENCE_ID,
                        "source": "dex",
                        "scope": "case_evidence",
                        "structure_status": "verified",
                        "reference_status": "referenced",
                        "reachability": "reachable",
                        "snippet": f"raw-snippet-{BENIGN_MARKER}",
                        "location": ARBITRARY_PATH_MARKER,
                        "provenance": {"note": BENIGN_MARKER},
                    }
                ],
            }
        ],
        "endpoints": [
            {
                "value": f"https://{BENIGN_MARKER}.example/endpoint",
                "kind": "url",
                "enrichment": {
                    "attribution": {
                        "ips": [
                            {
                                "ip": "198.51.100.43",
                                "edge_provider": {"name": "Cloudflare", "contact": BENIGN_MARKER},
                            }
                        ]
                    }
                },
                "evidences": [
                    {
                        "evidence_id": UNKNOWN_CODES_EVIDENCE_ID,
                        "source": f"unknown-source-{BENIGN_MARKER}",
                        "scope": f"unknown-scope-{BENIGN_MARKER}",
                        "structure_status": f"unknown-struct-{BENIGN_MARKER}",
                        "reference_status": f"unknown-ref-{BENIGN_MARKER}",
                        "reachability": f"unknown-reach-{BENIGN_MARKER}",
                        "snippet": BENIGN_MARKER,
                        "location": ARBITRARY_PATH_MARKER,
                    }
                ],
            },
            {
                "value": f"edge-{BENIGN_MARKER}.example",
                "kind": "domain",
                "enrichment": {
                    "attribution": {
                        "ips": [{"edge_provider": {"name": f"edge-{BENIGN_MARKER}"}}]
                    }
                },
            },
        ],
        "findings": [],
    }


def _populate_synthetic_corpus(corpus_dir: Path) -> dict[str, Any]:
    reports_dir = corpus_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    active_bytes = json.dumps(
        _build_report_payload(ACTIVE_SHA), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    active_report_path = reports_dir / "active.report.json"
    active_report_path.write_bytes(active_bytes)
    active_report_digest = hashlib.sha256(active_bytes).hexdigest()

    quarantined_bytes = json.dumps(
        _build_report_payload(QUARANTINED_SHA), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    quarantined_report_path = reports_dir / "quarantined.report.json"
    quarantined_report_path.write_bytes(quarantined_bytes)
    quarantined_report_digest = hashlib.sha256(quarantined_bytes).hexdigest()

    tampered_original_bytes = json.dumps(
        _build_report_payload(TAMPERED_SHA), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    tampered_expected_digest = hashlib.sha256(tampered_original_bytes).hexdigest()
    tampered_report_path = reports_dir / "tampered.report.json"
    tampered_report_path.write_bytes(
        tampered_original_bytes + f"\n/* {BENIGN_MARKER} */".encode("utf-8")
    )

    synthetic_bytes = json.dumps(
        _build_report_payload(SYNTHETIC_FLAGGED_SHA), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    synthetic_report_path = reports_dir / "synthetic.report.json"
    synthetic_report_path.write_bytes(synthetic_bytes)
    synthetic_report_digest = hashlib.sha256(synthetic_bytes).hexdigest()

    manifest_rows: list[dict[str, Any]] = [
        {
            "sample_sha256": ACTIVE_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "package_name": ACTIVE_PKG,
            "relation_status": "qualified_candidates",
            "repack_identity_verdict": "self_built",
            "passive_ja4": [ACTIVE_JA4],
            "report_path": "reports/active.report.json",
            "report_bytes_sha256": active_report_digest,
            "catalog_authority_materialized": True,
            "apk_path": ARBITRARY_PATH_MARKER,
            "raw_note": BENIGN_MARKER,
        },
        {
            "sample_sha256": QUARANTINED_SHA,
            "tool_version": "2.0.5",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "package_name": QUARANTINED_PKG,
            "relation_status": "qualified_candidates",
            "repack_identity_verdict": "repack_suspected",
            "passive_ja4": [QUARANTINED_JA4],
            "report_path": "reports/quarantined.report.json",
            "report_bytes_sha256": quarantined_report_digest,
            "record_state": "active",
            "catalog_authority_materialized": True,
            "apk_path": ARBITRARY_PATH_MARKER,
            "raw_note": BENIGN_MARKER,
        },
        {
            "sample_sha256": TAMPERED_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "package_name": TAMPERED_PKG,
            "relation_status": "unknown",
            "repack_identity_verdict": "unknown",
            "passive_ja4": [],
            "report_path": "reports/tampered.report.json",
            "report_bytes_sha256": tampered_expected_digest,
            "catalog_authority_materialized": True,
            "raw_note": BENIGN_MARKER,
        },
        {
            "sample_sha256": SYNTHETIC_FLAGGED_SHA,
            "sample_sha256_synthetic": True,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "unpacked",
            "package_name": SYNTHETIC_PKG,
            "relation_status": "unknown",
            "repack_identity_verdict": "unknown",
            "passive_ja4": [],
            "report_path": "reports/synthetic.report.json",
            "report_bytes_sha256": synthetic_report_digest,
            "catalog_authority_materialized": True,
            "raw_note": BENIGN_MARKER,
        },
    ]

    catalog_rows: list[dict[str, Any]] = [
        {
            "sample_sha256": ACTIVE_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "case_ids": ["case-alpha", f"case-{BENIGN_MARKER}"],
            "record_state": "active",
            "record_state_reason": None,
            "ingest_sequence": 1,
        },
        {
            "sample_sha256": QUARANTINED_SHA,
            "tool_version": "2.0.5",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "case_ids": ["case-quarantined"],
            "record_state": "quarantined",
            "record_state_reason": f"obsolete-{BENIGN_MARKER}",
            "ingest_sequence": 2,
        },
        {
            "sample_sha256": TAMPERED_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "case_ids": [],
            "record_state": "active",
            "record_state_reason": None,
            "ingest_sequence": 3,
        },
        {
            "sample_sha256": SYNTHETIC_FLAGGED_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "unpacked",
            "case_ids": ["case-synth"],
            "record_state": "active",
            "record_state_reason": None,
            "ingest_sequence": 4,
        },
    ]

    _write_jsonl(corpus_dir / "manifest.jsonl", manifest_rows)
    _write_jsonl(corpus_dir / "catalog.jsonl", catalog_rows)

    return {
        "active_report_digest": active_report_digest,
        "quarantined_report_digest": quarantined_report_digest,
        "tampered_expected_digest": tampered_expected_digest,
        "manifest_rows": manifest_rows,
        "catalog_rows": catalog_rows,
    }


BLOCKED_EMPTY_SHA = hashlib.sha256(b"fxapk-mcp-fixture-blocked-empty-v1").hexdigest()
BLOCKED_ABSENT_SHA = hashlib.sha256(b"fxapk-mcp-fixture-blocked-absent-v1").hexdigest()
BLOCKED_RECOGNIZED_SHA = hashlib.sha256(b"fxapk-mcp-fixture-blocked-recognized-v1").hexdigest()


def _blocked_state_report(sample_sha256: str, blocked: object) -> dict[str, Any]:
    visibility: dict[str, Any] = {
        "sources": {"dex": "complete", "manifest": "complete"},
        "claims": {
            "static_endpoint_exhaustive": {
                "eligible": False,
                "missing_sources": ["java"],
                "unassessed_sources": ["runtime"],
            }
        },
    }
    if blocked is not None:
        visibility["blocked_claims"] = blocked
    return {"meta": {"sample_sha256": sample_sha256, "visibility": visibility}}


def _populate_blocked_states_corpus(corpus_dir: Path) -> None:
    reports_dir = corpus_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    manifest_rows: list[dict[str, Any]] = []
    catalog_rows: list[dict[str, Any]] = []
    cases = (
        ("empty", BLOCKED_EMPTY_SHA, []),
        ("absent", BLOCKED_ABSENT_SHA, None),
        (
            "recognized",
            BLOCKED_RECOGNIZED_SHA,
            ["static_endpoint_exhaustive", f"unknown-claim-{BENIGN_MARKER}"],
        ),
    )
    for seq, (name, sha, blocked) in enumerate(cases, start=1):
        raw = json.dumps(_blocked_state_report(sha, blocked), sort_keys=True).encode("utf-8")
        (reports_dir / f"{name}.report.json").write_bytes(raw)
        manifest_rows.append(
            {
                "sample_sha256": sha,
                "tool_version": "2.0.6",
                "ruleset_digest": RULESET_DIGEST,
                "evidence_surface": "static",
                "package_name": f"com.example.fixture.{name}",
                "relation_status": "unknown",
                "repack_identity_verdict": "unknown",
                "passive_ja4": [],
                "report_path": f"reports/{name}.report.json",
                "report_bytes_sha256": hashlib.sha256(raw).hexdigest(),
                "catalog_authority_materialized": True,
            }
        )
        catalog_rows.append(
            {
                "sample_sha256": sha,
                "tool_version": "2.0.6",
                "ruleset_digest": RULESET_DIGEST,
                "evidence_surface": "static",
                "case_ids": [],
                "record_state": "active",
                "record_state_reason": None,
                "ingest_sequence": seq,
            }
        )
    _write_jsonl(corpus_dir / "manifest.jsonl", manifest_rows)
    _write_jsonl(corpus_dir / "catalog.jsonl", catalog_rows)


@pytest.fixture
def mcp_modules(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Import fxapk_mcp pure-Python modules from the current repository tree."""
    plugin_src_resolved = _PLUGIN_SRC.resolve()
    assert plugin_src_resolved.is_dir(), "plugins/fxapk-mcp/src must exist in repo"
    monkeypatch.syspath_prepend(str(plugin_src_resolved))

    for mod_name in list(sys.modules):
        if mod_name == "fxapk_mcp" or mod_name.startswith("fxapk_mcp."):
            mod = sys.modules.get(mod_name)
            mod_file = getattr(mod, "__file__", None)
            if mod_file is None or not Path(mod_file).resolve().is_relative_to(plugin_src_resolved):
                monkeypatch.delitem(sys.modules, mod_name, raising=False)

    corpus_io = importlib.import_module("fxapk_mcp.corpus_io")
    projection = importlib.import_module("fxapk_mcp.projection")
    report_views = importlib.import_module("fxapk_mcp.report_views")

    for mod in (corpus_io, projection, report_views):
        assert mod.__file__ is not None
        assert Path(mod.__file__).resolve().is_relative_to(plugin_src_resolved)

    return SimpleNamespace(
        corpus_io=corpus_io,
        projection=projection,
        report_views=report_views,
    )


def test_cold_empty_corpus_creates_no_files(
    tmp_path: Path, mcp_modules: SimpleNamespace
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, "cold_empty")
    before = _snapshot_tree(corpus_dir)
    assert before == {}

    entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert entries == []

    match_res = mcp_modules.projection.corpus_match(entries, sample_sha256=ACTIVE_SHA)
    assert match_res == {
        "status": "ok",
        "match_count": 0,
        "truncated": False,
        "entries_scanned": 0,
        "matches": [],
    }

    slice_res = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
    )
    assert slice_res["status"] == "not_found"

    claims_res = mcp_modules.report_views.blocked_claims(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )
    assert claims_res["status"] == "not_found"

    layers_res = mcp_modules.report_views.five_layer_attribution(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )
    assert layers_res["status"] == "not_found"

    assert _snapshot_tree(corpus_dir) == before == {}


def test_normalized_active_vs_catalog_quarantined_and_actual_sha256(
    tmp_path: Path, mcp_modules: SimpleNamespace
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, "active_vs_quarantined")
    _populate_synthetic_corpus(corpus_dir)
    before = _snapshot_tree(corpus_dir)

    entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    returned_shas = {row["sample_sha256"] for row in entries}
    assert ACTIVE_SHA in returned_shas
    assert QUARANTINED_SHA not in returned_shas

    active_row = next(row for row in entries if row["sample_sha256"] == ACTIVE_SHA)
    assert active_row["record_state"] == "active"
    assert active_row["catalog_authority_materialized"] is True
    assert len(active_row["case_ids"]) == 2

    # Active sample matches by actual SHA-256, package_name, and passive_ja4.
    by_sha = mcp_modules.projection.corpus_match(entries, sample_sha256=ACTIVE_SHA)
    assert by_sha["status"] == "ok"
    assert by_sha["match_count"] == 1
    assert by_sha["matches"][0]["sample_sha256"] == ACTIVE_SHA
    assert by_sha["matches"][0]["package_name"] == ACTIVE_PKG
    assert by_sha["matches"][0]["case_count"] == 2
    assert by_sha["matches"][0]["passive_ja4"] == [ACTIVE_JA4]
    _assert_no_leaks(by_sha, corpus_root=corpus_dir)

    by_pkg = mcp_modules.projection.corpus_match(entries, package_name=ACTIVE_PKG)
    assert by_pkg["status"] == "ok"
    assert by_pkg["match_count"] == 1
    assert by_pkg["matches"][0]["sample_sha256"] == ACTIVE_SHA

    by_ja4 = mcp_modules.projection.corpus_match(entries, passive_ja4=ACTIVE_JA4)
    assert by_ja4["status"] == "ok"
    assert by_ja4["match_count"] == 1
    assert by_ja4["matches"][0]["sample_sha256"] == ACTIVE_SHA

    # Catalog-quarantined row is never visible via any filter or report view.
    for kwargs in (
        {"sample_sha256": QUARANTINED_SHA},
        {"package_name": QUARANTINED_PKG},
        {"passive_ja4": QUARANTINED_JA4},
    ):
        q_res = mcp_modules.projection.corpus_match(entries, **kwargs)
        assert q_res["status"] == "ok"
        assert q_res["match_count"] == 0
        assert q_res["matches"] == []
        _assert_no_leaks(q_res, corpus_root=corpus_dir)

    assert (
        mcp_modules.report_views.evidence_slice(
            corpus_dir, sample_sha256=QUARANTINED_SHA, evidence_id=EVIDENCE_ID
        )["status"]
        == "not_found"
    )
    assert (
        mcp_modules.report_views.blocked_claims(
            corpus_dir, sample_sha256=QUARANTINED_SHA
        )["status"]
        == "not_found"
    )
    assert (
        mcp_modules.report_views.five_layer_attribution(
            corpus_dir, sample_sha256=QUARANTINED_SHA
        )["status"]
        == "not_found"
    )

    with pytest.raises(mcp_modules.corpus_io.CorpusReadError):
        mcp_modules.corpus_io.verified_report_bytes(
            corpus_dir,
            {
                "sample_sha256": QUARANTINED_SHA,
                "record_state": "quarantined",
                "report_path": "reports/quarantined.report.json",
                "report_bytes_sha256": ACTIVE_SHA,
            },
        )

    # Synthetic-flagged SHA-256 is excluded from SHA matching and omitted on projection.
    synth_by_sha = mcp_modules.projection.corpus_match(
        entries, sample_sha256=SYNTHETIC_FLAGGED_SHA
    )
    assert synth_by_sha["status"] == "ok"
    assert synth_by_sha["match_count"] == 0

    synth_by_pkg = mcp_modules.projection.corpus_match(
        entries, package_name=SYNTHETIC_PKG
    )
    assert synth_by_pkg["status"] == "ok"
    assert synth_by_pkg["match_count"] == 1
    assert "sample_sha256" not in synth_by_pkg["matches"][0]
    _assert_no_leaks(synth_by_pkg, corpus_root=corpus_dir)

    assert (
        mcp_modules.report_views.blocked_claims(
            corpus_dir, sample_sha256=SYNTHETIC_FLAGGED_SHA
        )["status"]
        == "not_found"
    )

    assert _snapshot_tree(corpus_dir) == before


@pytest.mark.parametrize(
    "corruption_mode",
    ["invalid_json", "missing_catalog_row", "invalid_state", "nan_constant"],
)
def test_corrupt_catalog_fails_closed(
    tmp_path: Path, mcp_modules: SimpleNamespace, corruption_mode: str
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, f"corrupt_{corruption_mode}")
    fixture_meta = _populate_synthetic_corpus(corpus_dir)
    catalog_path = corpus_dir / "catalog.jsonl"

    if corruption_mode == "invalid_json":
        catalog_path.write_text(f"{{corrupt {BENIGN_MARKER}\n", encoding="utf-8")
    elif corruption_mode == "missing_catalog_row":
        _write_jsonl(catalog_path, fixture_meta["catalog_rows"][1:])
    elif corruption_mode == "invalid_state":
        bad_rows = [dict(row) for row in fixture_meta["catalog_rows"]]
        bad_rows[0]["record_state"] = f"bogus-{BENIGN_MARKER}"
        _write_jsonl(catalog_path, bad_rows)
    elif corruption_mode == "nan_constant":
        catalog_path.write_text(
            json.dumps(fixture_meta["catalog_rows"][0]).replace("1}", "NaN}") + "\n",
            encoding="utf-8",
        )

    before = _snapshot_tree(corpus_dir)

    with pytest.raises(mcp_modules.corpus_io.CorpusReadError) as exc_info:
        mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    _assert_no_text_leaks(str(exc_info.value), corpus_root=corpus_dir)

    for result in (
        mcp_modules.report_views.evidence_slice(
            corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
        ),
        mcp_modules.report_views.blocked_claims(corpus_dir, sample_sha256=ACTIVE_SHA),
        mcp_modules.report_views.five_layer_attribution(
            corpus_dir, sample_sha256=ACTIVE_SHA
        ),
    ):
        assert result == {"status": "unavailable", "reason": "corpus read failed"}
        _assert_no_leaks(result, corpus_root=corpus_dir)

    assert _snapshot_tree(corpus_dir) == before


def test_immutable_digest_mismatch_refuses_archived_payload(
    tmp_path: Path, mcp_modules: SimpleNamespace
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, "digest_mismatch")
    _populate_synthetic_corpus(corpus_dir)
    before = _snapshot_tree(corpus_dir)

    entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    tampered_row = next(row for row in entries if row["sample_sha256"] == TAMPERED_SHA)

    with pytest.raises(mcp_modules.corpus_io.CorpusReadError, match="digest mismatch") as exc_info:
        mcp_modules.corpus_io.verified_report_bytes(corpus_dir, tampered_row)
    _assert_no_text_leaks(str(exc_info.value), corpus_root=corpus_dir)

    for result in (
        mcp_modules.report_views.evidence_slice(
            corpus_dir, sample_sha256=TAMPERED_SHA, evidence_id=EVIDENCE_ID
        ),
        mcp_modules.report_views.blocked_claims(corpus_dir, sample_sha256=TAMPERED_SHA),
        mcp_modules.report_views.five_layer_attribution(
            corpus_dir, sample_sha256=TAMPERED_SHA
        ),
    ):
        assert result == {"status": "unavailable", "reason": "report read failed"}
        _assert_no_leaks(result, corpus_root=corpus_dir)

    assert _snapshot_tree(corpus_dir) == before


def test_report_views_project_only_known_codes_without_raw_values(
    tmp_path: Path, mcp_modules: SimpleNamespace
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, "projected_views")
    fixture_meta = _populate_synthetic_corpus(corpus_dir)
    active_digest = fixture_meta["active_report_digest"]
    before = _snapshot_tree(corpus_dir)

    # 1. 16-hex evidence_slice: known codes preserved, raw fields stripped.
    known_slice = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
    )
    assert known_slice == {
        "status": "ok",
        "evidence_id": EVIDENCE_ID,
        "match_count": 1,
        "multiple_matches": False,
        "truncated": False,
        "matches": [
            {
                "collection": "leads",
                "source": "dex",
                "evidence_scope": "case_evidence",
                "status": {
                    "structure_status": "verified",
                    "reference_status": "referenced",
                    "reachability": "reachable",
                },
            }
        ],
        "sample_sha256": ACTIVE_SHA,
        "report_bytes_sha256": active_digest,
    }
    _assert_no_leaks(known_slice, corpus_root=corpus_dir)

    # Unknown evidence metadata codes clamp to "unknown" with zero raw echo.
    clamped_slice = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=UNKNOWN_CODES_EVIDENCE_ID
    )
    assert clamped_slice["status"] == "ok"
    assert clamped_slice["matches"] == [
        {
            "collection": "endpoints",
            "source": "unknown",
            "evidence_scope": "unknown",
            "status": {
                "structure_status": "unknown",
                "reference_status": "unknown",
                "reachability": "unknown",
            },
        }
    ]
    _assert_no_leaks(clamped_slice, corpus_root=corpus_dir)

    missing_slice = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=MISSING_EVIDENCE_ID
    )
    assert missing_slice["status"] == "not_found"
    assert missing_slice["matches"] == []
    _assert_no_leaks(missing_slice, corpus_root=corpus_dir)

    # 2. blocked_claims: only known sources and claim codes projected.
    claims = mcp_modules.report_views.blocked_claims(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )
    assert claims["status"] == "ok"
    assert claims["sample_sha256"] == ACTIVE_SHA
    assert claims["report_bytes_sha256"] == active_digest
    assert claims["degraded"] is True
    assert claims["blocked_claims"] == [
        "runtime_contact_observed",
        "static_endpoint_exhaustive",
    ]
    assert claims["sources"] == {
        "dex": "stub_only",
        "java": "timeout",
        "manifest": "complete",
        "native": "complete",
        "resource": "partial",
        "runtime": "unavailable",
    }
    assert set(claims["claims"]) == {
        "no_contact_harvesting",
        "static_endpoint_exhaustive",
    }
    assert claims["claims"]["static_endpoint_exhaustive"] == {
        "eligible": False,
        "missing_sources": ["dex"],
        "unassessed_sources": ["java"],
    }
    assert claims["claims"]["no_contact_harvesting"] == {
        "eligible": True,
        "missing_sources": [],
        "unassessed_sources": [],
    }
    _assert_no_leaks(claims, corpus_root=corpus_dir)

    # 3. five_layer_attribution: only known layer/gap/provider codes projected.
    layers = mcp_modules.report_views.five_layer_attribution(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )
    assert layers["status"] == "ok"
    assert layers["sample_sha256"] == ACTIVE_SHA
    assert layers["report_bytes_sha256"] == active_digest
    assert layers["target_count"] == 1
    assert layers["truncated"] is False
    target = layers["targets"][0]
    assert target["target_index"] == 0
    assert target["kind"] == "domain"
    assert target["status"] == "partial"
    assert target["layers"] == {
        "runtime_evidence": "complete",
        "resource_registration": "partial",
        "bgp_announcement": "failed",
        "hosting_delivery": "partial",
        "request_target": "complete",
    }
    assert target["origin_required"] is True
    assert target["origin_status"] == "missing"
    assert target["gaps"] == ["bgp_announcement", "origin"]
    assert target["provider_request"]["category"] == "edge_delivery"
    assert target["provider_request"]["role"] == "edge_provider"
    assert target["provider_request"]["relationship_status"] == "supported_by_layer_evidence"
    assert target["provider_request"]["establishes_business_ownership"] is False
    assert len(target["provider_request"]["evidence_checklist"]) > 0
    assert len(target["provider_request"]["required_identifiers"]) > 0
    _assert_no_leaks(layers, corpus_root=corpus_dir)
    assert "198.51.100.42" not in json.dumps(layers)

    assert _snapshot_tree(corpus_dir) == before


def test_blocked_claims_downgrades_contradicted_complete_java_and_handles_legacy_or_invalid(
    mcp_modules: SimpleNamespace,
) -> None:
    from fxapk.core.visibility import PERSISTED_VISIBILITY_INVALID_NOTE

    partial_receipt = {
        "status": "ok",
        "complete": False,
        "scan": {
            "files_scanned": 4,
            "files_total": 10,
            "truncated_files": 2,
        },
    }

    # 1. Persisted complete Java (dict and legacy scalar) contradicted by verified partial receipt.
    for java_entry in (
        {"visibility": "complete", "why": [f"raw-java-why-{BENIGN_MARKER}"]},
        "complete",
    ):
        report = {
            "meta": {
                "jadx_receipt": partial_receipt,
                "visibility": {
                    "degraded": False,
                    "sources": {
                        "manifest": "complete",
                        "dex": {"visibility": "complete"},
                        "java": java_entry,
                        "native": "complete",
                        "resource": "complete",
                        "runtime": "unavailable",
                    },
                    "blocked_claims": ["runtime_contact_observed"],
                    "claims": {
                        "static_endpoint_exhaustive": {
                            "eligible": True,
                            "missing_sources": [],
                            "unassessed_sources": [],
                        },
                        "no_hardcoded_credential": {
                            "eligible": True,
                            "missing_sources": [],
                            "unassessed_sources": [],
                        },
                    },
                },
            }
        }
        projected = mcp_modules.report_views.project_blocked_claims(report)
        assert projected["status"] == "ok"
        assert projected["sources"]["java"] == "partial"
        assert projected["sources"]["manifest"] == "complete"
        assert projected["degraded"] is True
        assert projected["blocked_claims"] == [
            "no_hardcoded_credential",
            "runtime_contact_observed",
            "static_endpoint_exhaustive",
        ]
        assert projected["claims"]["static_endpoint_exhaustive"] == {
            "eligible": False,
            "missing_sources": ["java"],
            "unassessed_sources": [],
        }
        assert projected["claims"]["no_hardcoded_credential"] == {
            "eligible": False,
            "missing_sources": ["java"],
            "unassessed_sources": [],
        }
        assert "note" not in projected
        serialized = json.dumps(projected, ensure_ascii=False)
        assert BENIGN_MARKER not in serialized
        assert "raw-java-why" not in serialized

    # 2. Invalid visibility level clamps to unknown with fixed note and zero raw echo.
    invalid_level_report = {
        "meta": {
            "visibility": {
                "sources": {
                    "dex": f"raw-invalid-level-{BENIGN_MARKER}",
                    "java": {
                        "visibility": "bogus-level",
                        "why": [f"raw-reason-{BENIGN_MARKER}"],
                    },
                },
                "blocked_claims": [],
            }
        }
    }
    invalid_proj = mcp_modules.report_views.project_blocked_claims(invalid_level_report)
    assert invalid_proj["status"] == "ok"
    assert invalid_proj["sources"]["dex"] == "unknown"
    assert invalid_proj["sources"]["java"] == "unknown"
    assert invalid_proj["note"] == PERSISTED_VISIBILITY_INVALID_NOTE
    invalid_serialized = json.dumps(invalid_proj, ensure_ascii=False)
    assert BENIGN_MARKER not in invalid_serialized
    assert "raw-invalid-level" not in invalid_serialized
    assert "bogus-level" not in invalid_serialized
    assert "raw-reason" not in invalid_serialized

    # 3. Invalid visibility container fails closed with fixed note and zero raw echo.
    bad_container_report = {
        "meta": {
            "visibility": {
                "sources": {"dex": "complete"},
                "blocked_claims": [],
                "notes": f"raw-bad-notes-{BENIGN_MARKER}",
            }
        }
    }
    bad_proj = mcp_modules.report_views.project_blocked_claims(bad_container_report)
    assert bad_proj == {
        "status": "unavailable",
        "reason": PERSISTED_VISIBILITY_INVALID_NOTE,
    }
    assert BENIGN_MARKER not in json.dumps(bad_proj, ensure_ascii=False)


def test_five_layer_attribution_projects_multi_ip_per_ip_roles_anonymously(
    mcp_modules: SimpleNamespace,
) -> None:
    report = {
        "meta": {
            "closure": {
                "targets": [
                    {
                        "kind": "domain",
                        "status": "partial",
                        "value": "example.invalid",
                        "layers": {
                            "runtime_evidence": {"status": "complete"},
                            "resource_registration": {"status": "partial"},
                            "bgp_announcement": {"status": "complete"},
                            "hosting_delivery": {"status": "partial"},
                            "request_target": {
                                "status": "complete",
                                "evidence": {
                                    "per_ip": {
                                        "198.51.100.10": {
                                            "provider_role": "edge_delivery",
                                            "relationship_status": "supported_by_layer_evidence",
                                            "provider": "SECRET_EDGE_PROVIDER",
                                        },
                                        "203.0.113.20": {
                                            "provider_role": "hosting_or_network_provider",
                                            "relationship_status": "candidate",
                                            "provider": "SECRET_HOSTING_PROVIDER",
                                        },
                                    }
                                },
                            },
                        },
                        "origin": {"required": True, "status": "missing"},
                        "gaps": ["origin"],
                    }
                ]
            }
        }
    }

    projected = mcp_modules.report_views.project_five_layer_attribution(report)
    assert projected["status"] == "ok"
    assert projected["target_count"] == 1
    req = projected["targets"][0]["provider_request"]
    assert req["category"] == "unresolved"
    assert req["role"] == "unknown"
    assert req["relationship_status"] == "unknown"
    assert req["establishes_business_ownership"] is False
    assert req["resolved_roles_truncated"] is False
    assert req["resolved_roles_partial"] is False
    assert len(req["resolved_roles"]) == 2
    by_cat = {item["category"]: item for item in req["resolved_roles"]}
    assert set(by_cat) == {"edge_delivery", "hosting_or_network_provider"}
    assert by_cat["edge_delivery"]["role"] == "edge_provider"
    assert by_cat["edge_delivery"]["relationship_status"] == "supported_by_layer_evidence"
    assert by_cat["edge_delivery"]["establishes_business_ownership"] is False
    assert len(by_cat["edge_delivery"]["evidence_checklist"]) > 0
    assert by_cat["hosting_or_network_provider"]["role"] == "hosting_provider"
    assert by_cat["hosting_or_network_provider"]["relationship_status"] == "candidate"
    assert by_cat["hosting_or_network_provider"]["establishes_business_ownership"] is False
    assert len(by_cat["hosting_or_network_provider"]["evidence_checklist"]) > 0

    serialized = json.dumps(projected, ensure_ascii=False, sort_keys=True)
    for forbidden in (
        "198.51.100.10",
        "203.0.113.20",
        "SECRET_EDGE_PROVIDER",
        "SECRET_HOSTING_PROVIDER",
        "example.invalid",
    ):
        assert forbidden not in serialized


def test_provider_roles_projects_observed_roles_from_merged_catalog(
    mcp_modules: SimpleNamespace,
) -> None:
    from fxapk.core.provider_review import catalog_providers

    rv = mcp_modules.report_views
    entries = catalog_providers()
    report = _build_report_payload(ACTIVE_SHA)

    full = rv.project_provider_roles(report, catalog_entries=entries)
    assert full["status"] == "ok"
    assert full["attributed_endpoint_count"] == 2
    assert full["unobserved_endpoint_count"] == 1
    assert full["establishes_origin"] is False
    assert full["establishes_operator"] is False
    assert full["observations"] == [
        {
            "endpoint_index": 0,
            "endpoint_kind": "url",
            "provider_id": "cloudflare",
            "observed_role": "edge_provider",
            "role_scope": "edge_layer_only",
            "basis": "observed_attribution_layer",
        }
    ]
    (cf,) = full["providers"]
    assert cf["provider_id"] == "cloudflare"
    assert cf["observed_roles"] == ["edge_provider"]
    assert cf["intake_status"] == "verified_official"
    assert cf["references"] and all(
        ref["kind"] == "public_policy" and ref["reviewed_on"] == "2026-11-29"
        for ref in cf["references"]
    )
    assert [c["role"] for c in cf["request_checklists"]] == ["edge_provider"]
    assert cf["request_checklists"][0]["evidence_checklist"] == list(rv._EDGE_EVIDENCE_CHECKLIST)
    serialized = json.dumps(full, ensure_ascii=False)
    for forbidden in (BENIGN_MARKER, "198.51.100.43", "://", "match_keywords", "hosting_provider\""):
        assert forbidden not in serialized

    hosting_only = rv.project_provider_roles(
        report, catalog_entries=entries, role="hosting_provider"
    )
    assert hosting_only["observation_count"] == 0
    assert hosting_only["providers"] == []
    assert hosting_only["unobserved_endpoint_count"] == 2

    compact = rv.project_provider_roles(report, catalog_entries=entries, compact=True)
    assert compact["compact"] is True
    assert "observations" not in compact
    assert set(compact["providers"][0]) == {
        "provider_id",
        "catalog_candidate_roles",
        "intake_status",
        "references",
        "observed_roles",
        "endpoint_count",
        "request_checklists",
    }
    assert compact["providers"][0]["request_checklists"] == cf["request_checklists"]
    assert set(compact["providers"][0]["references"][0]) == {"kind", "reviewed_on"}

    assert rv.project_provider_roles({"endpoints": [{"value": "x"}]}, catalog_entries=entries) == {
        "status": "unavailable",
        "reason": "endpoint attribution missing",
    }
    for bad in ({"role": "origin_network"}, {"provider_id": "../x"}, {"compact": "yes"}):
        res = rv.provider_roles(Path("unused"), sample_sha256=ACTIVE_SHA, **bad)
        assert res["status"] == "invalid_query"
    assert rv.provider_roles(
        Path("unused"), sample_sha256=ACTIVE_SHA, provider_id="nonexistent_provider"
    ) == {"status": "invalid_query", "reason": "unknown provider_id"}


def test_malformed_filters_reject_instead_of_widening(
    tmp_path: Path, mcp_modules: SimpleNamespace
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, "malformed_filters")
    _populate_synthetic_corpus(corpus_dir)
    before = _snapshot_tree(corpus_dir)

    entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)

    bad_match_calls = [
        ({}, "at least one filter required"),
        ({"sample_sha256": f"bad-{BENIGN_MARKER}"}, "invalid sample_sha256"),
        ({"sample_sha256": ACTIVE_SHA.upper()}, "invalid sample_sha256"),
        # Valid SHA + malformed package_name MUST reject, never widen to SHA match.
        (
            {"sample_sha256": ACTIVE_SHA, "package_name": f"../{BENIGN_MARKER}"},
            "invalid package_name",
        ),
        # Valid package_name + malformed passive_ja4 MUST reject, never widen.
        (
            {"package_name": ACTIVE_PKG, "passive_ja4": f"bad-ja4-{BENIGN_MARKER}"},
            "invalid passive_ja4",
        ),
    ]
    for kwargs, expected_reason in bad_match_calls:
        res = mcp_modules.projection.corpus_match(entries, **kwargs)
        assert res == {
            "status": "invalid_query",
            "reason": expected_reason,
            "matches": [],
        }
        _assert_no_leaks(res, corpus_root=corpus_dir)

    bad_report_results = [
        (
            mcp_modules.report_views.evidence_slice(
                corpus_dir,
                sample_sha256=ACTIVE_SHA,
                evidence_id=f"bad-{BENIGN_MARKER}",
            ),
            "invalid evidence_id",
        ),
        (
            mcp_modules.report_views.evidence_slice(
                corpus_dir,
                sample_sha256=f"bad-{BENIGN_MARKER}",
                evidence_id=EVIDENCE_ID,
            ),
            "invalid sample_sha256",
        ),
        (
            mcp_modules.report_views.blocked_claims(
                corpus_dir,
                sample_sha256=ACTIVE_SHA,
                report_bytes_sha256=f"bad-{BENIGN_MARKER}",
            ),
            "invalid report_bytes_sha256",
        ),
        (
            mcp_modules.report_views.five_layer_attribution(
                corpus_dir,
                sample_sha256=f"bad-{BENIGN_MARKER}",
            ),
            "invalid sample_sha256",
        ),
    ]
    for res, expected_reason in bad_report_results:
        assert res == {"status": "invalid_query", "reason": expected_reason}
        _assert_no_leaks(res, corpus_root=corpus_dir)

    assert _snapshot_tree(corpus_dir) == before


def test_case_count_counts_all_unique_normalized_cases_past_16_without_labels(
    mcp_modules: SimpleNamespace,
) -> None:
    valid_cases = [f"case-unique-{i:03d}" for i in range(25)]
    raw_case_ids: list[object] = [
        *valid_cases,
        "  case-unique-000  ",  # duplicate after normalization
        "case-unique-001",  # exact duplicate
        "",
        "   ",
        "../escape-case",
        "C:windows-drive-case",
        123,
    ]
    entry = {
        "sample_sha256": ACTIVE_SHA,
        "package_name": ACTIVE_PKG,
        "evidence_surface": "static",
        "record_state": "active",
        "case_ids": raw_case_ids,
    }

    res = mcp_modules.projection.corpus_match([entry], sample_sha256=ACTIVE_SHA)
    assert res["status"] == "ok"
    assert res["match_count"] == 1
    match = res["matches"][0]
    assert match["case_count"] == 25
    assert match["case_count_exact"] is False
    assert "case_ids" not in match
    assert "case_id" not in match

    serialized = json.dumps(res, ensure_ascii=False, sort_keys=True)
    for cid in valid_cases:
        assert cid not in serialized
    assert "escape-case" not in serialized
    assert "windows-drive-case" not in serialized


def test_read_manifest_entries_passes_zero_or_one_annotation_to_materialize(
    tmp_path: Path,
    mcp_modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    corpus_dir = _make_corpus_dir(tmp_path, "linear_materialize")
    _populate_synthetic_corpus(corpus_dir)
    before = _snapshot_tree(corpus_dir)

    from fxapk.core import corpus_catalog

    real_materialize = corpus_catalog.materialize
    seen_lengths: list[int] = []

    def _spy_materialize(entry: dict[str, Any], catalog_entries: list[dict[str, Any]]) -> dict[str, Any]:
        seen_lengths.append(len(catalog_entries))
        return real_materialize(entry, catalog_entries)

    monkeypatch.setattr(corpus_catalog, "materialize", _spy_materialize)

    entries, _snapshot = mcp_modules.corpus_io.read_manifest_entries_with_snapshot(corpus_dir)
    assert seen_lengths
    assert all(length == 1 for length in seen_lengths)
    assert [e["sample_sha256"] for e in entries] == [ACTIVE_SHA, TAMPERED_SHA, SYNTHETIC_FLAGGED_SHA]
    assert _snapshot_tree(corpus_dir) == before

    # Legacy manifest-only corpus (no catalog file): materialize receives empty list (0 annotations).
    legacy_dir = _make_corpus_dir(tmp_path, "legacy_zero_annotation")
    _write_jsonl(
        legacy_dir / "manifest.jsonl",
        [
            {
                "sample_sha256": ACTIVE_SHA,
                "tool_version": "2.0.6",
                "package_name": ACTIVE_PKG,
                "ruleset_digest": RULESET_DIGEST,
                "evidence_surface": "static",
                "case_id": "legacy-case-001",
            }
        ],
    )
    legacy_before = _snapshot_tree(legacy_dir)
    seen_lengths.clear()

    legacy_entries, _legacy_snapshot = mcp_modules.corpus_io.read_manifest_entries_with_snapshot(legacy_dir)
    assert seen_lengths == [0]
    assert len(legacy_entries) == 1
    assert legacy_entries[0]["case_ids"] == ["legacy-case-001"]
    assert _snapshot_tree(legacy_dir) == legacy_before

def _assert_stdio_tool_result(
    result: Any,
    *,
    expected_status: str,
    corpus_root: Path,
) -> dict[str, Any]:
    """Validate both TextContent and structuredContent on an MCP CallToolResult."""
    dumped = result.model_dump(by_alias=True)
    _assert_no_leaks(dumped, corpus_root=corpus_root)
    assert dumped.get("isError") is not True

    content = dumped.get("content")
    assert isinstance(content, list) and len(content) >= 1
    text_items = [item for item in content if isinstance(item, dict) and item.get("type") == "text"]
    assert len(text_items) >= 1
    text_payload = json.loads(text_items[0]["text"])

    structured = dumped.get("structuredContent")
    assert isinstance(structured, dict)
    assert text_payload == structured
    assert structured.get("status") == expected_status
    return structured


EDGE_HOSTING_SHA = hashlib.sha256(b"fxapk-mcp-fixture-edge-hosting-v1").hexdigest()


def _add_edge_hosting_report(corpus_dir: Path, fixture_meta: dict[str, Any]) -> None:
    """Append one active report whose endpoint has a Cloudflare edge and an AWS hosting layer."""
    report = {
        "meta": {"sample_sha256": EDGE_HOSTING_SHA},
        "endpoints": [
            {
                "value": f"https://{BENIGN_MARKER}.example/split",
                "kind": "url",
                "enrichment": {
                    "attribution": {
                        "ips": [
                            {
                                "ip": "198.51.100.44",
                                "edge_provider": {"name": "Cloudflare"},
                                "hosting_provider": {
                                    "name": "Amazon",
                                    "category": "cloud",
                                    "role": "cloud_host",
                                    "matched_signals": ["rdap_org"],
                                },
                            }
                        ]
                    }
                },
            }
        ],
    }
    data = json.dumps(report, ensure_ascii=False, sort_keys=True).encode("utf-8")
    (corpus_dir / "reports" / "edge_hosting.report.json").write_bytes(data)
    manifest_rows = [
        *fixture_meta["manifest_rows"],
        {
            "sample_sha256": EDGE_HOSTING_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "package_name": "com.example.fixture.edgehosting",
            "relation_status": "unknown",
            "repack_identity_verdict": "unknown",
            "passive_ja4": [],
            "report_path": "reports/edge_hosting.report.json",
            "report_bytes_sha256": hashlib.sha256(data).hexdigest(),
            "catalog_authority_materialized": True,
        },
    ]
    catalog_rows = [
        *fixture_meta["catalog_rows"],
        {
            "sample_sha256": EDGE_HOSTING_SHA,
            "tool_version": "2.0.6",
            "ruleset_digest": RULESET_DIGEST,
            "evidence_surface": "static",
            "case_ids": [],
            "record_state": "active",
            "record_state_reason": None,
            "ingest_sequence": 5,
        },
    ]
    _write_jsonl(corpus_dir / "manifest.jsonl", manifest_rows)
    _write_jsonl(corpus_dir / "catalog.jsonl", catalog_rows)


def test_mcp_stdio_sdk_v2_3_readonly_surface(tmp_path: Path) -> None:
    """Optional real MCP SDK v2.3 stdio subprocess test; skips only when SDK absent."""
    pytest.importorskip("mcp")
    try:
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
    except ImportError:
        pytest.skip("mcp SDK v2.3 ClientSession/stdio_client unavailable")

    corpus_dir = _make_corpus_dir(tmp_path, "stdio_corpus")
    fixture_meta = _populate_synthetic_corpus(corpus_dir)
    _add_edge_hosting_report(corpus_dir, fixture_meta)
    before_corpus = _snapshot_tree(corpus_dir)

    cold_dir = _make_corpus_dir(tmp_path, "stdio_cold")
    before_cold = _snapshot_tree(cold_dir)

    stderr_path = tmp_path / "mcp_stdio_stderr.log"

    env: dict[str, str] = {}
    for key in ("TEMP", "TMP", "TMPDIR", "XDG_CACHE_HOME"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    pp_parts = [str(_PLUGIN_SRC.resolve()), str(_REPO_ROOT.resolve())]
    existing_pp = os.environ.get("PYTHONPATH", "")
    if existing_pp:
        pp_parts.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    async def _exercise_populated() -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-m", "fxapk_mcp.server", "--corpus-root", str(corpus_dir)],
            env=env,
        )
        with stderr_path.open("w", encoding="utf-8") as errlog_fh:
            async with stdio_client(params, errlog=errlog_fh) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=20.0,
                ) as session:
                    init_res = await session.initialize()
                    caps = init_res.capabilities
                    assert caps.tools is not None

                    tools_res = await session.list_tools()
                    tools_by_name = {tool.name: tool for tool in tools_res.tools}
                    assert set(tools_by_name) == EXPECTED_TOOLS
                    for tool in tools_res.tools:
                        tool_dump = tool.model_dump(by_alias=True)
                        annotations = tool_dump.get("annotations") or {}
                        assert annotations.get("readOnlyHint") is True
                        assert annotations.get("destructiveHint") is False
                        assert annotations.get("idempotentHint") is True
                        assert annotations.get("openWorldHint") is False
                        props = set((tool_dump.get("inputSchema") or {}).get("properties", {}))
                        assert not (props & {"corpus_root", "path", "report_path", "transport", "url"})

                    # Confirm no resources or prompts are exposed.
                    for list_fn, attr in (
                        (session.list_resources, "resources"),
                        (session.list_prompts, "prompts"),
                    ):
                        try:
                            listed = await list_fn()
                        except Exception as exc:
                            _assert_no_text_leaks(str(exc), corpus_root=corpus_dir)
                        else:
                            assert getattr(listed, attr) == []

                    # Success invocations across all four tools.
                    match_out = _assert_stdio_tool_result(
                        await session.call_tool("corpus_match", {"sample_sha256": ACTIVE_SHA}),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert match_out["match_count"] == 1
                    assert match_out["matches"][0]["sample_sha256"] == ACTIVE_SHA
                    assert match_out["matches"][0]["case_count"] == 2

                    slice_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "evidence_slice",
                            {"sample_sha256": ACTIVE_SHA, "evidence_id": EVIDENCE_ID},
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert slice_out["match_count"] == 1
                    assert slice_out["report_bytes_sha256"] == fixture_meta["active_report_digest"]

                    claims_out = _assert_stdio_tool_result(
                        await session.call_tool("blocked_claims", {"sample_sha256": ACTIVE_SHA}),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert claims_out["blocked_claims"] == [
                        "runtime_contact_observed",
                        "static_endpoint_exhaustive",
                    ]

                    layers_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "five_layer_attribution", {"sample_sha256": ACTIVE_SHA}
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert layers_out["target_count"] == 1
                    assert layers_out["targets"][0]["gaps"] == ["bgp_announcement", "origin"]

                    compact_claims = _assert_stdio_tool_result(
                        await session.call_tool(
                            "blocked_claims", {"sample_sha256": ACTIVE_SHA, "compact": True}
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert compact_claims["compact"] is True
                    assert compact_claims["blocked_claims_state"] == "recognized"
                    assert compact_claims["unrecognized_blocked_count"] == 1
                    assert "sources" not in compact_claims and "claims" not in compact_claims

                    roles_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "provider_roles",
                            {"sample_sha256": ACTIVE_SHA, "role": "edge_provider"},
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert [p["provider_id"] for p in roles_out["providers"]] == ["cloudflare"]
                    assert roles_out["establishes_origin"] is False
                    assert "198.51.100.43" not in json.dumps(roles_out)

                    compact_roles = _assert_stdio_tool_result(
                        await session.call_tool(
                            "provider_roles",
                            {"sample_sha256": ACTIVE_SHA, "provider_id": "cloudflare", "compact": True},
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert compact_roles["observation_count"] == 1
                    assert "observations" not in compact_roles

                    _assert_stdio_tool_result(
                        await session.call_tool(
                            "provider_roles", {"sample_sha256": ACTIVE_SHA, "role": "origin"}
                        ),
                        expected_status="invalid_query",
                        corpus_root=corpus_dir,
                    )
                    split_roles = _assert_stdio_tool_result(
                        await session.call_tool(
                            "provider_roles", {"sample_sha256": EDGE_HOSTING_SHA, "compact": True}
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    by_pid = {p["provider_id"]: p for p in split_roles["providers"]}
                    assert set(by_pid) == {"aws", "cloudflare"}
                    edge_lists = by_pid["cloudflare"]["request_checklists"]
                    host_lists = by_pid["aws"]["request_checklists"]
                    assert [c["role"] for c in edge_lists] == ["edge_provider"]
                    assert [c["role"] for c in host_lists] == ["hosting_provider"]
                    assert by_pid["aws"]["observed_roles"] == ["hosting_provider"]
                    assert "edge_provider" in by_pid["aws"]["catalog_candidate_roles"]
                    assert edge_lists[0]["role_scope"] == "edge_layer_only"
                    assert host_lists[0]["role_scope"] == "hosting_layer_only"
                    assert "origin configuration" in edge_lists[0]["evidence_checklist"]
                    assert "tenant identity" in host_lists[0]["evidence_checklist"]
                    assert edge_lists[0]["evidence_checklist"] != host_lists[0]["evidence_checklist"]
                    assert all(
                        c["establishes_business_ownership"] is False for c in edge_lists + host_lists
                    )
                    split_text = json.dumps(split_roles)
                    for forbidden in ("198.51.100.44", "rdap_org", "match_keywords", "://"):
                        assert forbidden not in split_text

                    # Failure invocations: malformed filter, quarantined sample, digest mismatch.
                    bad_filter_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "corpus_match",
                            {
                                "sample_sha256": ACTIVE_SHA,
                                "package_name": f"../{BENIGN_MARKER}",
                            },
                        ),
                        expected_status="invalid_query",
                        corpus_root=corpus_dir,
                    )
                    assert bad_filter_out["matches"] == []

                    _assert_stdio_tool_result(
                        await session.call_tool(
                            "evidence_slice",
                            {"sample_sha256": QUARANTINED_SHA, "evidence_id": EVIDENCE_ID},
                        ),
                        expected_status="not_found",
                        corpus_root=corpus_dir,
                    )

                    tampered_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "evidence_slice",
                            {"sample_sha256": TAMPERED_SHA, "evidence_id": EVIDENCE_ID},
                        ),
                        expected_status="unavailable",
                        corpus_root=corpus_dir,
                    )
                    assert tampered_out["reason"] == "report read failed"

                    # Non-existent / write-like tool call fails cleanly without leaking internals.
                    try:
                        err_res = await session.call_tool(
                            "write_corpus", {"path": ARBITRARY_PATH_MARKER}
                        )
                    except Exception as exc:
                        _assert_no_text_leaks(str(exc), corpus_root=corpus_dir)
                    else:
                        err_dump = err_res.model_dump(by_alias=True)
                        assert err_dump.get("isError") is True
                        _assert_no_leaks(err_dump, corpus_root=corpus_dir)

    async def _exercise_cold_empty() -> None:
        cold_stderr = tmp_path / "mcp_stdio_cold_stderr.log"
        params = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-m", "fxapk_mcp.server", "--corpus-root", str(cold_dir)],
            env=env,
        )
        with cold_stderr.open("w", encoding="utf-8") as errlog_fh:
            async with stdio_client(params, errlog=errlog_fh) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=20.0,
                ) as session:
                    await session.initialize()
                    res = _assert_stdio_tool_result(
                        await session.call_tool("corpus_match", {"sample_sha256": ACTIVE_SHA}),
                        expected_status="ok",
                        corpus_root=cold_dir,
                    )
                    assert res["match_count"] == 0
                    assert res["matches"] == []
        _assert_no_text_leaks(
            cold_stderr.read_text(encoding="utf-8", errors="replace"),
            corpus_root=cold_dir,
        )

    async def _exercise_blocked_states() -> None:
        states_stderr = tmp_path / "mcp_stdio_states_stderr.log"
        params = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-m", "fxapk_mcp.server", "--corpus-root", str(states_dir)],
            env=env,
        )
        with states_stderr.open("w", encoding="utf-8") as errlog_fh:
            async with stdio_client(params, errlog=errlog_fh) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=20.0,
                ) as session:
                    await session.initialize()
                    expected = {
                        BLOCKED_EMPTY_SHA: ("explicit_empty", [], 0),
                        BLOCKED_ABSENT_SHA: ("unavailable", [], 0),
                        BLOCKED_RECOGNIZED_SHA: ("recognized", ["static_endpoint_exhaustive"], 1),
                    }
                    for sha, (state, blocked, unknown_count) in expected.items():
                        for compact in (False, True):
                            out = _assert_stdio_tool_result(
                                await session.call_tool(
                                    "blocked_claims", {"sample_sha256": sha, "compact": compact}
                                ),
                                expected_status="ok",
                                corpus_root=states_dir,
                            )
                            assert out["blocked_claims_state"] == state
                            assert out["blocked_claims"] == blocked
                            assert out["unrecognized_blocked_count"] == unknown_count
                            assert ("claims" in out) is not compact
                            if blocked:
                                gap = out["gap_provenance"][0]
                                assert gap["claim"] == "static_endpoint_exhaustive"
                                assert gap["provenance"] == "persisted"
                                assert gap["missing_sources"] == ["java"]
                                assert ("unassessed_sources" in gap) is not compact
                            else:
                                assert out["gap_provenance"] == []
                    _assert_stdio_tool_result(
                        await session.call_tool(
                            "blocked_claims", {"sample_sha256": BLOCKED_EMPTY_SHA, "compact": "1"}
                        ),
                        expected_status="invalid_query",
                        corpus_root=states_dir,
                    )
                    _assert_stdio_tool_result(
                        await session.call_tool(
                            "provider_roles", {"sample_sha256": BLOCKED_EMPTY_SHA}
                        ),
                        expected_status="unavailable",
                        corpus_root=states_dir,
                    )

    asyncio.run(_exercise_populated())
    _assert_no_text_leaks(
        stderr_path.read_text(encoding="utf-8", errors="replace"),
        corpus_root=corpus_dir,
    )
    assert _snapshot_tree(corpus_dir) == before_corpus

    asyncio.run(_exercise_cold_empty())
    assert _snapshot_tree(cold_dir) == before_cold == {}

    states_dir = _make_corpus_dir(tmp_path, "stdio_blocked_states")
    _populate_blocked_states_corpus(states_dir)
    before_states = _snapshot_tree(states_dir)
    asyncio.run(_exercise_blocked_states())
    assert _snapshot_tree(states_dir) == before_states


_OLD_CORE_SITECUSTOMIZE = '''\
"""Synthetic pre-catalog fxapk core: drop only the provider catalog API."""
import fxapk.core.provider_review as _pr

for _name in ("load_provider_subpoena_catalog", "catalog_providers", "observed_catalog_roles"):
    delattr(_pr, _name)
'''


def test_mcp_stdio_old_core_without_catalog_api(tmp_path: Path) -> None:
    """Older core lacking the catalog API: startup and four tools unchanged, provider_roles unavailable."""
    pytest.importorskip("mcp")
    try:
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
    except ImportError:
        pytest.skip("mcp SDK v2.3 ClientSession/stdio_client unavailable")

    shim_dir = tmp_path / "old_core_shim"
    shim_dir.mkdir()
    (shim_dir / "sitecustomize.py").write_text(_OLD_CORE_SITECUSTOMIZE, encoding="utf-8")
    corpus_dir = _make_corpus_dir(tmp_path, "stdio_old_core")
    fixture_meta = _populate_synthetic_corpus(corpus_dir)
    before = _snapshot_tree(corpus_dir)
    stderr_path = tmp_path / "mcp_stdio_old_core_stderr.log"

    env: dict[str, str] = {}
    for key in ("TEMP", "TMP", "TMPDIR", "XDG_CACHE_HOME"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    pp_parts = [str(shim_dir.resolve()), str(_PLUGIN_SRC.resolve()), str(_REPO_ROOT.resolve())]
    existing_pp = os.environ.get("PYTHONPATH", "")
    if existing_pp:
        pp_parts.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    async def _exercise() -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-m", "fxapk_mcp.server", "--corpus-root", str(corpus_dir)],
            env=env,
        )
        with stderr_path.open("w", encoding="utf-8") as errlog_fh:
            async with stdio_client(params, errlog=errlog_fh) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream, write_stream, read_timeout_seconds=20.0
                ) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    assert {t.name for t in tools_res.tools} == EXPECTED_TOOLS
                    for tool in tools_res.tools:
                        annotations = tool.model_dump(by_alias=True).get("annotations") or {}
                        assert annotations.get("readOnlyHint") is True

                    match_out = _assert_stdio_tool_result(
                        await session.call_tool("corpus_match", {"sample_sha256": ACTIVE_SHA}),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert match_out["match_count"] == 1
                    slice_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "evidence_slice",
                            {"sample_sha256": ACTIVE_SHA, "evidence_id": EVIDENCE_ID},
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert slice_out["report_bytes_sha256"] == fixture_meta["active_report_digest"]
                    claims_out = _assert_stdio_tool_result(
                        await session.call_tool("blocked_claims", {"sample_sha256": ACTIVE_SHA}),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert claims_out["blocked_claims"] == [
                        "runtime_contact_observed",
                        "static_endpoint_exhaustive",
                    ]
                    layers_out = _assert_stdio_tool_result(
                        await session.call_tool(
                            "five_layer_attribution", {"sample_sha256": ACTIVE_SHA}
                        ),
                        expected_status="ok",
                        corpus_root=corpus_dir,
                    )
                    assert layers_out["target_count"] == 1

                    roles_out = _assert_stdio_tool_result(
                        await session.call_tool("provider_roles", {"sample_sha256": ACTIVE_SHA}),
                        expected_status="unavailable",
                        corpus_root=corpus_dir,
                    )
                    assert set(roles_out) == {"status", "reason"}
                    assert "matching fxapk checkout" in roles_out["reason"]
                    _assert_stdio_tool_result(
                        await session.call_tool(
                            "provider_roles", {"sample_sha256": ACTIVE_SHA, "role": "origin"}
                        ),
                        expected_status="invalid_query",
                        corpus_root=corpus_dir,
                    )

    asyncio.run(_exercise())
    _assert_no_text_leaks(
        stderr_path.read_text(encoding="utf-8", errors="replace"),
        corpus_root=corpus_dir,
    )
    assert _snapshot_tree(corpus_dir) == before


def _snapshot_tree_with_mtime(root: Path) -> dict[str, tuple[str, str | None, int]]:
    """Capture complete path set, file byte SHA-256 digests, and lstat mtime_ns under root."""
    snapshot: dict[str, tuple[str, str | None, int]] = {}
    if not root.exists():
        return snapshot
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for dname in dirnames:
            full = base / dname
            st = os.lstat(full)
            snapshot[full.relative_to(root).as_posix()] = ("dir", None, int(st.st_mtime_ns))
        for fname in filenames:
            full = base / fname
            st = os.lstat(full)
            digest = hashlib.sha256(full.read_bytes()).hexdigest()
            snapshot[full.relative_to(root).as_posix()] = ("file", digest, int(st.st_mtime_ns))
    return snapshot


def _make_private_derived_corpus_dir(tmp_path: Path, name: str) -> Path:
    from fxapk.core import corpus_sqlite

    corpus_dir = tmp_path / name
    corpus_dir.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        status = corpus_sqlite._create_private_windows_dir(corpus_dir)
        if status == "error":
            corpus_dir.mkdir(parents=True, exist_ok=True)
    else:
        os.mkdir(corpus_dir, 0o700)
    avail = corpus_sqlite.check_backend_availability(corpus_dir)
    if not avail.available:
        pytest.skip(f"derived SQLite index unavailable in test env: {avail.reason}")
    return corpus_dir.resolve()


def _populate_modern_derived_corpus(corpus_dir: Path) -> dict[str, Any]:
    """Synthetic corpus whose manifest rows carry current scope/relation index markers."""
    from fxapk.core import corpus

    meta = _populate_synthetic_corpus(corpus_dir)
    upgraded_rows: list[dict[str, Any]] = []
    for row in meta["manifest_rows"]:
        item = dict(row)
        item["case_ioc_scope_indexed"] = True
        item["relation_index_version"] = corpus.RELATION_INDEX_VERSION
        upgraded_rows.append(item)
    _write_jsonl(corpus_dir / "manifest.jsonl", upgraded_rows)
    meta["manifest_rows"] = upgraded_rows
    return meta


def test_mcp_reuses_verified_derived_sqlite_readonly_zero_mutation_and_exact_jsonl_parity(
    tmp_path: Path,
    mcp_modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cold generation validates JSONL+catalog; subsequent query hits verified immutable SQLite."""
    from fxapk.core import corpus, corpus_catalog, corpus_sqlite

    corpus_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_derived_hit")
    fixture_meta = _populate_modern_derived_corpus(corpus_dir)

    # Authoritative JSONL baselines before any derived SQLite index exists.
    jsonl_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    jsonl_match_active = mcp_modules.projection.corpus_match(
        jsonl_entries, sample_sha256=ACTIVE_SHA
    )
    jsonl_match_quarantined = mcp_modules.projection.corpus_match(
        jsonl_entries, sample_sha256=QUARANTINED_SHA
    )
    jsonl_slice = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
    )
    jsonl_claims = mcp_modules.report_views.blocked_claims(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )
    jsonl_layers = mcp_modules.report_views.five_layer_attribution(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )
    jsonl_roles = mcp_modules.report_views.provider_roles(
        corpus_dir, sample_sha256=ACTIVE_SHA
    )

    # Pre-build derived SQLite index outside MCP and clear in-memory authority cache
    # to simulate a cold MCP startup over a corpus with an existing derived DB.
    corpus.load_materialized_manifest(corpus_dir, use_derived_index=True)
    mcp_modules.corpus_io._clear_verified_authority_cache()
    db_path = corpus_dir / ".derived_index" / corpus_sqlite.DEFAULT_DB_FILENAME
    assert db_path.is_file()
    for suffix in ("-wal", "-shm", "-journal"):
        assert not (Path(os.fspath(db_path) + suffix)).exists()

    before = _snapshot_tree_with_mtime(corpus_dir)

    # 1. Cold generation MUST validate authoritative JSONL+catalog and compare initially.
    real_parse_jsonl = mcp_modules.corpus_io._parse_jsonl_rows
    real_read_immutable = corpus_sqlite.CorpusSqliteIndex.read_snapshot_immutable
    parsed_labels: list[str] = []
    immutable_calls = 0

    def _spy_parse(raw: bytes, *, label: str) -> list[dict]:
        parsed_labels.append(label)
        return real_parse_jsonl(raw, label=label)

    def _spy_read_immutable(self: Any, *a: Any, **kw: Any) -> Any:
        nonlocal immutable_calls
        immutable_calls += 1
        return real_read_immutable(self, *a, **kw)

    monkeypatch.setattr(mcp_modules.corpus_io, "_parse_jsonl_rows", _spy_parse)
    monkeypatch.setattr(
        corpus_sqlite.CorpusSqliteIndex, "read_snapshot_immutable", _spy_read_immutable
    )

    cold_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert cold_entries == jsonl_entries
    assert parsed_labels == ["catalog", "manifest"]
    assert immutable_calls == 1
    assert _snapshot_tree_with_mtime(corpus_dir) == before

    # Mutate caller-owned objects from Query 1 to verify cache immutability.
    cold_entries[0]["case_ids"].append("caller-mutated-case")
    cold_entries[0]["package_name"] = "com.example.mutated.caller"
    cold_entries.clear()

    # 2. Subsequent verified query achieves a genuine positive SQLite cache hit
    #    (authenticated against the in-memory authority proof, without JSONL parse).
    def _fail_jsonl_parse(*_a: object, **_kw: object) -> list[dict]:
        raise AssertionError("subsequent verified query must hit immutable SQLite index")

    def _fail_materialize(*_a: object, **_kw: object) -> dict:
        raise AssertionError("subsequent verified query must not re-materialize JSONL")

    monkeypatch.setattr(mcp_modules.corpus_io, "_parse_jsonl_rows", _fail_jsonl_parse)
    monkeypatch.setattr(corpus_catalog, "materialize", _fail_materialize)
    immutable_calls = 0

    sqlite_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert immutable_calls == 1
    assert sqlite_entries == jsonl_entries
    assert QUARANTINED_SHA not in {row["sample_sha256"] for row in sqlite_entries}

    assert (
        mcp_modules.projection.corpus_match(sqlite_entries, sample_sha256=ACTIVE_SHA)
        == jsonl_match_active
    )
    assert (
        mcp_modules.projection.corpus_match(sqlite_entries, sample_sha256=QUARANTINED_SHA)
        == jsonl_match_quarantined
    )
    assert (
        mcp_modules.report_views.evidence_slice(
            corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
        )
        == jsonl_slice
    )
    assert (
        mcp_modules.report_views.blocked_claims(corpus_dir, sample_sha256=ACTIVE_SHA)
        == jsonl_claims
    )
    assert (
        mcp_modules.report_views.five_layer_attribution(
            corpus_dir, sample_sha256=ACTIVE_SHA
        )
        == jsonl_layers
    )
    assert (
        mcp_modules.report_views.provider_roles(corpus_dir, sample_sha256=ACTIVE_SHA)
        == jsonl_roles
    )
    assert immutable_calls >= 5

    # Mutating Query 2's returned rows also cannot affect Query 3.
    sqlite_entries[0]["case_ids"].clear()
    sqlite_entries.pop()
    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == jsonl_entries

    # Tampered report digest refusal still fails closed via SQLite-selected row.
    tampered = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=TAMPERED_SHA, evidence_id=EVIDENCE_ID
    )
    assert tampered == {"status": "unavailable", "reason": "report read failed"}
    assert jsonl_slice["report_bytes_sha256"] == fixture_meta["active_report_digest"]
    _assert_no_leaks(jsonl_slice, corpus_root=corpus_dir)

    # Zero files created, zero bytes changed, zero mtime changes anywhere under corpus.
    assert _snapshot_tree_with_mtime(corpus_dir) == before

    # 3. Even with settled old timestamps, MCP still verifies bounded content digests
    #    on repeat reads (never skipping rehash based solely on stat timestamps).
    old_ns = os.lstat(corpus_dir / "manifest.jsonl").st_mtime_ns - 10_000_000_000
    for fname in ("manifest.jsonl", "catalog.jsonl"):
        p = corpus_dir / fname
        st = os.lstat(p)
        os.utime(p, ns=(st.st_atime_ns, old_ns))
    settled_before = _snapshot_tree_with_mtime(corpus_dir)

    real_hash = mcp_modules.corpus_io._hash_bounded_regular_file
    hash_calls = 0

    def _spy_hash(*a: Any, **kw: Any) -> str | None:
        nonlocal hash_calls
        hash_calls += 1
        return real_hash(*a, **kw)

    monkeypatch.setattr(mcp_modules.corpus_io, "_hash_bounded_regular_file", _spy_hash)
    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == jsonl_entries
    assert hash_calls >= 2
    assert _snapshot_tree_with_mtime(corpus_dir) == settled_before


def _write_matching_revision_sqlite(
    corpus_dir: Path,
    rows: list[dict[str, Any]],
) -> None:
    """Write internally self-consistent derived SQLite rows stamped with current source revision."""
    from fxapk.core import corpus, corpus_catalog, corpus_sqlite

    cache_dir = corpus_sqlite.ensure_private_derived_index_dir(
        corpus_dir, corpus.DERIVED_INDEX_DIR
    )
    assert cache_dir is not None
    rev = corpus._derived_index_revision(
        corpus_sqlite,
        corpus_catalog.catalog_revision(corpus_dir),
        corpus.manifest_revision(corpus_dir),
    )
    idx = corpus_sqlite.CorpusSqliteIndex(cache_dir)
    meta = idx.replace_rows(rows, revision=rev)
    assert meta is not None
    for suffix in ("-wal", "-shm", "-journal"):
        assert not Path(os.fspath(idx.db_path) + suffix).exists()


def test_mcp_rejects_internally_consistent_mismatched_derived_sqlite_cache(
    tmp_path: Path,
    mcp_modules: SimpleNamespace,
) -> None:
    """Self-consistent derived SQLite DB with matching revision_id but wrong rows is rejected."""
    from fxapk.core import corpus

    corpus_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_mismatch_db")
    fixture_meta = _populate_modern_derived_corpus(corpus_dir)
    authoritative_all = corpus.load_materialized_manifest(
        corpus_dir, use_derived_index=False
    )
    expected_active = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    mcp_modules.corpus_io._clear_verified_authority_cache()

    # 1. Quarantined row marked active inside self-consistent derived DB -> never accepted.
    unquarantined_rows: list[dict[str, Any]] = []
    for row in authoritative_all:
        copy_row = dict(row)
        if copy_row["sample_sha256"] == QUARANTINED_SHA:
            copy_row["record_state"] = "active"
            copy_row["record_state_reason"] = None
        unquarantined_rows.append(copy_row)
    _write_matching_revision_sqlite(corpus_dir, unquarantined_rows)
    mcp_modules.corpus_io._clear_verified_authority_cache()
    before_unq = _snapshot_tree_with_mtime(corpus_dir)

    for _ in range(2):
        got = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
        assert got == expected_active
        assert QUARANTINED_SHA not in {r["sample_sha256"] for r in got}
        assert (
            mcp_modules.projection.corpus_match(got, sample_sha256=QUARANTINED_SHA)[
                "match_count"
            ]
            == 0
        )
        assert (
            mcp_modules.report_views.evidence_slice(
                corpus_dir, sample_sha256=QUARANTINED_SHA, evidence_id=EVIDENCE_ID
            )["status"]
            == "not_found"
        )
    assert _snapshot_tree_with_mtime(corpus_dir) == before_unq

    # 2. Altered case_ids and swapped active row order with matching revision_id -> rejected.
    altered_rows = [dict(row) for row in reversed(authoritative_all)]
    for copy_row in altered_rows:
        if copy_row["sample_sha256"] == ACTIVE_SHA:
            copy_row["case_ids"] = ["case-alpha"]
    _write_matching_revision_sqlite(corpus_dir, altered_rows)
    mcp_modules.corpus_io._clear_verified_authority_cache()
    before_alt = _snapshot_tree_with_mtime(corpus_dir)

    for _ in range(2):
        got_alt = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
        assert got_alt == expected_active
        match_alt = mcp_modules.projection.corpus_match(
            got_alt, sample_sha256=ACTIVE_SHA
        )
        assert match_alt["matches"][0]["case_count"] == 2
    assert _snapshot_tree_with_mtime(corpus_dir) == before_alt

    # 3. Post-certification DB tampering (same revision_id, spoofed row field) -> caught & evicted.
    _write_matching_revision_sqlite(corpus_dir, authoritative_all)
    mcp_modules.corpus_io._clear_verified_authority_cache()
    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == expected_active
    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == expected_active

    spoofed_rows = [dict(row) for row in authoritative_all]
    for copy_row in spoofed_rows:
        if copy_row["sample_sha256"] == ACTIVE_SHA:
            copy_row["package_name"] = "com.example.fixture.spoofed"
    _write_matching_revision_sqlite(corpus_dir, spoofed_rows)
    before_spoof = _snapshot_tree_with_mtime(corpus_dir)

    post_tamper = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert post_tamper == expected_active
    assert (
        mcp_modules.projection.corpus_match(
            post_tamper, package_name="com.example.fixture.spoofed"
        )["match_count"]
        == 0
    )
    assert _snapshot_tree_with_mtime(corpus_dir) == before_spoof

    # 4. Incomplete catalog.jsonl masked by matching revision_id in derived DB -> still fails closed.
    _write_jsonl(corpus_dir / "catalog.jsonl", fixture_meta["catalog_rows"][1:])
    _write_matching_revision_sqlite(corpus_dir, authoritative_all)
    mcp_modules.corpus_io._clear_verified_authority_cache()
    before_incomplete = _snapshot_tree_with_mtime(corpus_dir)

    for _ in range(2):
        with pytest.raises(mcp_modules.corpus_io.CorpusReadError):
            mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
        assert mcp_modules.report_views.evidence_slice(
            corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
        ) == {"status": "unavailable", "reason": "corpus read failed"}
    assert _snapshot_tree_with_mtime(corpus_dir) == before_incomplete


def _overwrite_in_place_preserving_stat(
    path: Path,
    old_bytes: bytes,
    new_bytes: bytes,
) -> None:
    """Overwrite fixed-length bytes in place and restore exact timestamps."""
    assert len(old_bytes) == len(new_bytes)
    st_before = os.lstat(path)
    raw = path.read_bytes()
    assert old_bytes in raw
    updated = raw.replace(old_bytes, new_bytes, 1)
    assert len(updated) == len(raw)
    with path.open("r+b") as handle:
        handle.seek(0)
        handle.write(updated)
        handle.flush()
    os.utime(path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
    st_after = os.lstat(path)
    assert (
        st_after.st_dev,
        st_after.st_ino,
        st_after.st_size,
        st_after.st_mtime_ns,
    ) == (
        st_before.st_dev,
        st_before.st_ino,
        st_before.st_size,
        st_before.st_mtime_ns,
    )


def test_mcp_detects_same_length_restored_mtime_source_updates(
    tmp_path: Path,
    mcp_modules: SimpleNamespace,
) -> None:
    """Same-length in-place manifest/catalog updates with restored mtime are detected."""
    from fxapk.core import corpus

    corpus_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_inplace_mtime")
    _populate_modern_derived_corpus(corpus_dir)
    corpus.load_materialized_manifest(corpus_dir, use_derived_index=True)
    mcp_modules.corpus_io._clear_verified_authority_cache()

    old_ns = os.lstat(corpus_dir / "manifest.jsonl").st_mtime_ns - 20_000_000_000
    for fname in ("manifest.jsonl", "catalog.jsonl"):
        target = corpus_dir / fname
        st = os.lstat(target)
        os.utime(target, ns=(st.st_atime_ns, old_ns))

    # Warm cold+subsequent verified SQLite reads before in-place source edits.
    initial_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == initial_entries

    # 1. Same-length in-place catalog.jsonl update with restored mtime_ns.
    _overwrite_in_place_preserving_stat(
        corpus_dir / "catalog.jsonl",
        b"case-alpha",
        b"case-bravo",
    )
    before_cat_edit = _snapshot_tree_with_mtime(corpus_dir)
    after_cat_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    active_after_cat = next(
        r for r in after_cat_entries if r["sample_sha256"] == ACTIVE_SHA
    )
    assert "case-bravo" in active_after_cat["case_ids"]
    assert "case-alpha" not in active_after_cat["case_ids"]
    assert _snapshot_tree_with_mtime(corpus_dir) == before_cat_edit

    # 2. Same-length in-place manifest.jsonl update with restored mtime_ns.
    updated_pkg = "com.example.fixture.actv02"
    assert len(updated_pkg) == len(ACTIVE_PKG)
    _overwrite_in_place_preserving_stat(
        corpus_dir / "manifest.jsonl",
        ACTIVE_PKG.encode("utf-8"),
        updated_pkg.encode("utf-8"),
    )
    before_man_edit = _snapshot_tree_with_mtime(corpus_dir)
    after_man_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert (
        mcp_modules.projection.corpus_match(after_man_entries, package_name=updated_pkg)[
            "match_count"
        ]
        == 1
    )
    assert (
        mcp_modules.projection.corpus_match(after_man_entries, package_name=ACTIVE_PKG)[
            "match_count"
        ]
        == 0
    )
    assert _snapshot_tree_with_mtime(corpus_dir) == before_man_edit

    # 3. Same-length restored-mtime change between snapshot capture and verified_report_bytes
    #    fails closed with CorpusReadError("corpus modified during read").
    snap_entries, snap_token = mcp_modules.corpus_io.read_manifest_entries_with_snapshot(
        corpus_dir
    )
    selected_active = next(
        r for r in snap_entries if r["sample_sha256"] == ACTIVE_SHA
    )
    _overwrite_in_place_preserving_stat(
        corpus_dir / "catalog.jsonl",
        b"case-bravo",
        b"case-delta",
    )
    before_race = _snapshot_tree_with_mtime(corpus_dir)
    with pytest.raises(
        mcp_modules.corpus_io.CorpusReadError, match="corpus modified during read"
    ):
        mcp_modules.corpus_io.verified_report_bytes(
            corpus_dir, selected_active, _snapshot=snap_token
        )
    assert _snapshot_tree_with_mtime(corpus_dir) == before_race

    # 4. Same-length in-place catalog corruption with restored mtime_ns fails closed.
    _overwrite_in_place_preserving_stat(
        corpus_dir / "catalog.jsonl",
        b'"active"',
        b'"bogus!"',
    )
    before_corrupt = _snapshot_tree_with_mtime(corpus_dir)
    with pytest.raises(mcp_modules.corpus_io.CorpusReadError):
        mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    assert mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
    ) == {"status": "unavailable", "reason": "corpus read failed"}
    assert _snapshot_tree_with_mtime(corpus_dir) == before_corrupt


@pytest.mark.parametrize(
    "sidecar_mode",
    ["nonempty_wal", "empty_wal", "shm", "journal"],
)
def test_mcp_derived_sqlite_wal_or_journal_sidecar_falls_back_to_jsonl_untouched(
    tmp_path: Path,
    mcp_modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    sidecar_mode: str,
) -> None:
    """Nonempty/present WAL, SHM, or journal forces transparent JSONL fallback with zero writes."""
    from fxapk.core import corpus, corpus_sqlite

    corpus_dir = _make_private_derived_corpus_dir(tmp_path, f"mcp_sidecar_{sidecar_mode}")
    _populate_modern_derived_corpus(corpus_dir)
    expected_entries = mcp_modules.corpus_io.read_manifest_entries(corpus_dir)
    expected_slice = mcp_modules.report_views.evidence_slice(
        corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
    )

    corpus.load_materialized_manifest(corpus_dir, use_derived_index=True)
    db_path = corpus_dir / ".derived_index" / corpus_sqlite.DEFAULT_DB_FILENAME
    assert db_path.is_file()
    # Certify authority proof first so sidecar presence is tested against a warm cache too.
    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == expected_entries

    if sidecar_mode == "nonempty_wal":
        Path(os.fspath(db_path) + "-wal").write_bytes(b"\x37\x7f\x06\x82" + b"\x00" * 64)
    elif sidecar_mode == "empty_wal":
        Path(os.fspath(db_path) + "-wal").write_bytes(b"")
    elif sidecar_mode == "shm":
        Path(os.fspath(db_path) + "-shm").write_bytes(b"\x00" * 64)
    elif sidecar_mode == "journal":
        Path(os.fspath(db_path) + "-journal").write_bytes(b"\xd9\xd5\x05\xf9" + b"\x00" * 64)

    before = _snapshot_tree_with_mtime(corpus_dir)

    def _fail_sqlite_open(*_a: object, **_kw: object) -> object:
        raise AssertionError("sidecar presence must skip opening derived SQLite DB")

    monkeypatch.setattr(
        corpus_sqlite.CorpusSqliteIndex, "read_snapshot_immutable", _fail_sqlite_open
    )

    assert mcp_modules.corpus_io.read_manifest_entries(corpus_dir) == expected_entries
    assert (
        mcp_modules.report_views.evidence_slice(
            corpus_dir, sample_sha256=ACTIVE_SHA, evidence_id=EVIDENCE_ID
        )
        == expected_slice
    )
    assert _snapshot_tree_with_mtime(corpus_dir) == before


def test_mcp_derived_sqlite_stale_unsafe_unsupported_and_legacy_fallbacks(
    tmp_path: Path,
    mcp_modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stale revision, corrupt/foreign/hardlinked DB, unsupported SQLite, and legacy rows fall back cleanly."""
    from fxapk.core import corpus, corpus_sqlite

    # 1. Stale revision after catalog update: falls back to authoritative JSONL, leaves DB untouched.
    stale_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_stale_rev")
    stale_meta = _populate_modern_derived_corpus(stale_dir)
    corpus.load_materialized_manifest(stale_dir, use_derived_index=True)

    updated_catalog = [dict(row) for row in stale_meta["catalog_rows"]]
    updated_catalog[0]["case_ids"] = [*updated_catalog[0]["case_ids"], "case-post-warm"]
    _write_jsonl(stale_dir / "catalog.jsonl", updated_catalog)
    before_stale = _snapshot_tree_with_mtime(stale_dir)

    stale_entries = mcp_modules.corpus_io.read_manifest_entries(stale_dir)
    active_row = next(r for r in stale_entries if r["sample_sha256"] == ACTIVE_SHA)
    assert "case-post-warm" in active_row["case_ids"]
    assert _snapshot_tree_with_mtime(stale_dir) == before_stale

    # Corrupting catalog after warming must still fail closed via JSONL without touching DB.
    (stale_dir / "catalog.jsonl").write_text("{corrupt-catalog\n", encoding="utf-8")
    before_corrupt_cat = _snapshot_tree_with_mtime(stale_dir)
    with pytest.raises(mcp_modules.corpus_io.CorpusReadError):
        mcp_modules.corpus_io.read_manifest_entries(stale_dir)
    assert _snapshot_tree_with_mtime(stale_dir) == before_corrupt_cat

    # 2. Foreign ordinary SQLite DB (missing APPLICATION_ID) -> transparent JSONL fallback.
    foreign_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_foreign_db")
    _populate_modern_derived_corpus(foreign_dir)
    expected_foreign = mcp_modules.corpus_io.read_manifest_entries(foreign_dir)
    corpus.load_materialized_manifest(foreign_dir, use_derived_index=True)
    foreign_db = foreign_dir / ".derived_index" / corpus_sqlite.DEFAULT_DB_FILENAME
    foreign_db.unlink()
    conn = sqlite3.connect(foreign_db)
    try:
        conn.execute("CREATE TABLE other (id INTEGER PRIMARY KEY)")
        conn.commit()
    finally:
        conn.close()
    before_foreign = _snapshot_tree_with_mtime(foreign_dir)
    assert mcp_modules.corpus_io.read_manifest_entries(foreign_dir) == expected_foreign
    assert _snapshot_tree_with_mtime(foreign_dir) == before_foreign

    # 3. Corrupt non-SQLite bytes in DB path -> transparent JSONL fallback.
    foreign_db.write_bytes(b"not-a-sqlite-database-at-all")
    before_garbage = _snapshot_tree_with_mtime(foreign_dir)
    assert mcp_modules.corpus_io.read_manifest_entries(foreign_dir) == expected_foreign
    assert _snapshot_tree_with_mtime(foreign_dir) == before_garbage

    # 4. Hardlinked DB file -> transparent JSONL fallback without touching link target.
    victim = tmp_path / "hardlink_victim.bin"
    victim.write_bytes(b"untouched-hardlink-victim")
    victim_before = hashlib.sha256(victim.read_bytes()).hexdigest()
    foreign_db.unlink()
    os.link(victim, foreign_db)
    before_hard = _snapshot_tree_with_mtime(foreign_dir)
    assert mcp_modules.corpus_io.read_manifest_entries(foreign_dir) == expected_foreign
    assert _snapshot_tree_with_mtime(foreign_dir) == before_hard
    assert hashlib.sha256(victim.read_bytes()).hexdigest() == victim_before

    # 5. Unsupported SQLite version (3.49.1) -> transparent JSONL fallback without touching DB.
    unsup_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_unsup_3491")
    _populate_modern_derived_corpus(unsup_dir)
    expected_unsup = mcp_modules.corpus_io.read_manifest_entries(unsup_dir)
    corpus.load_materialized_manifest(unsup_dir, use_derived_index=True)
    before_unsup = _snapshot_tree_with_mtime(unsup_dir)

    monkeypatch.setattr(corpus_sqlite.sqlite3, "sqlite_version", "3.49.1")
    monkeypatch.setattr(corpus_sqlite.sqlite3, "sqlite_version_info", (3, 49, 1))
    assert mcp_modules.corpus_io.read_manifest_entries(unsup_dir) == expected_unsup
    assert _snapshot_tree_with_mtime(unsup_dir) == before_unsup
    monkeypatch.undo()

    # 6. Legacy pre-marker manifest rows (no case_ioc_scope_indexed/relation_index_version):
    # core's SQLite writer sanitizes relation_status -> "unknown", so MCP must fall back to
    # authoritative JSONL to preserve exact JSONL results.
    legacy_dir = _make_private_derived_corpus_dir(tmp_path, "mcp_legacy_parity")
    _populate_synthetic_corpus(legacy_dir)
    expected_legacy = mcp_modules.corpus_io.read_manifest_entries(legacy_dir)
    corpus.load_materialized_manifest(legacy_dir, use_derived_index=True)
    before_legacy = _snapshot_tree_with_mtime(legacy_dir)

    legacy_entries = mcp_modules.corpus_io.read_manifest_entries(legacy_dir)
    assert legacy_entries == expected_legacy
    assert mcp_modules.corpus_io.read_manifest_entries(legacy_dir) == expected_legacy
    legacy_active = next(r for r in legacy_entries if r["sample_sha256"] == ACTIVE_SHA)
    assert legacy_active["relation_status"] == "qualified_candidates"
    assert _snapshot_tree_with_mtime(legacy_dir) == before_legacy

    # 7. In-memory authority verification cache stays strictly bounded by _VERIFIED_AUTHORITY_CACHE_MAX.
    max_cap = mcp_modules.corpus_io._VERIFIED_AUTHORITY_CACHE_MAX
    mcp_modules.corpus_io._clear_verified_authority_cache()
    for i in range(max_cap + 4):
        cap_dir = _make_private_derived_corpus_dir(tmp_path, f"mcp_cap_{i}")
        _populate_modern_derived_corpus(cap_dir)
        corpus.load_materialized_manifest(cap_dir, use_derived_index=True)
        assert len(mcp_modules.corpus_io.read_manifest_entries(cap_dir)) == 3
        assert len(mcp_modules.corpus_io._VERIFIED_AUTHORITY_CACHE) <= max_cap


def test_evidence_slice_deduplicates_identical_rendered_records_and_preserves_counts(
    mcp_modules: SimpleNamespace,
) -> None:
    shared_eid = hashlib.sha256(b"fxapk-mcp-fixture-shared-eid").hexdigest()[:16]
    report = {
        "leads": [
            {
                "source_refs": [
                    {
                        "evidence_id": shared_eid,
                        "source": "dex",
                        "scope": "case_evidence",
                        "structure_status": "parsed",
                        "reference_status": "referenced",
                        "reachability": "reachable",
                    }
                ]
            }
            for _ in range(40)
        ],
        "endpoints": [
            {
                "evidences": [
                    {
                        "evidence_id": shared_eid,
                        "source": "native",
                        "scope": "case_evidence",
                        "structure_status": "parsed",
                        "reference_status": "referenced",
                        "reachability": "reachable",
                    },
                ]
            }
        ],
    }

    shared_out = mcp_modules.report_views.project_evidence_slice(report, evidence_id=shared_eid)
    assert shared_out["status"] == "ok"
    assert shared_out["truncated"] is False
    assert shared_out["match_count"] == 41
    assert shared_out["multiple_matches"] is True
    assert shared_out["matches"] == [
        {
            "collection": "leads",
            "source": "dex",
            "evidence_scope": "case_evidence",
            "status": {
                "structure_status": "parsed",
                "reference_status": "referenced",
                "reachability": "reachable",
            },
        },
        {
            "collection": "endpoints",
            "source": "native",
            "evidence_scope": "case_evidence",
            "status": {
                "structure_status": "parsed",
                "reference_status": "referenced",
                "reachability": "reachable",
            },
        },
    ]

    bounded_eid = hashlib.sha256(b"fxapk-mcp-fixture-bounded-eid").hexdigest()[:16]
    allowed_sources = (
        "cert",
        "derived-native",
        "dex",
        "jadx",
        "js",
        "manifest",
        "native",
        "resource",
        "runtime",
        "runtime-pcap",
        "runtime-probe",
    )
    bounded_report = {
        collection: [
            {
                "evidences": [
                    {
                        "evidence_id": bounded_eid,
                        "source": src,
                        "scope": "case_evidence",
                        "structure_status": "parsed",
                        "reference_status": "referenced",
                        "reachability": "reachable",
                    }
                    for src in allowed_sources
                ]
            }
        ]
        for collection in ("leads", "endpoints", "findings")
    }
    bounded_out = mcp_modules.report_views.project_evidence_slice(
        bounded_report, evidence_id=bounded_eid
    )
    assert bounded_out["status"] == "partial"
    assert bounded_out["truncated"] is True
    assert bounded_out["match_count"] == 33
    assert bounded_out["multiple_matches"] is True
    assert len(bounded_out["matches"]) == mcp_modules.report_views.MAX_EVIDENCE_MATCHES


def test_mcp_views_fail_closed_alignment_for_claims_closure_and_non_active_records(
    mcp_modules: SimpleNamespace,
) -> None:
    claims_report = {
        "meta": {
            "visibility": {
                "sources": {"dex": "stub_only", "java": "unknown"},
                "blocked_claims": [],
                "claims": {
                    "static_endpoint_exhaustive": {
                        "eligible": True,
                        "missing_sources": ["dex", "dex"],
                        "unassessed_sources": ["dex", "java", "java"],
                    }
                },
            }
        }
    }
    claims_out = mcp_modules.report_views.project_blocked_claims(claims_report)
    assert claims_out["status"] == "ok"
    assert claims_out["claims"]["static_endpoint_exhaustive"] == {
        "eligible": False,
        "missing_sources": ["dex"],
        "unassessed_sources": ["dex", "java"],
    }

    closure_report = {
        "meta": {
            "closure": {
                "targets": [
                    {
                        "kind": "domain",
                        "status": "complete",
                        "origin": {"required": True, "status": "missing"},
                        "gaps": [],
                        "layers": {
                            "runtime_evidence": {"status": "complete"},
                            "resource_registration": {"status": "complete"},
                            "bgp_announcement": {"status": "complete"},
                            "hosting_delivery": {"status": "complete"},
                            "request_target": {
                                "status": "complete",
                                "evidence": {
                                    "provider_role": "edge_delivery",
                                    "relationship_status": "supported_by_layer_evidence",
                                },
                            },
                        },
                    }
                ]
            }
        }
    }
    closure_out = mcp_modules.report_views.project_five_layer_attribution(closure_report)
    assert closure_out["status"] == "ok"
    target = closure_out["targets"][0]
    assert target["status"] == "partial"
    assert "origin" in target["gaps"]

    inactive_res = mcp_modules.projection.corpus_match(
        [
            {
                "sample_sha256": ACTIVE_SHA,
                "package_name": ACTIVE_PKG,
                "record_state": "superseded",
            }
        ],
        sample_sha256=ACTIVE_SHA,
    )
    assert inactive_res["status"] == "ok"
    assert inactive_res["match_count"] == 0
    assert inactive_res["matches"] == []


def test_mcp_server_stderr_recovery_is_generic_and_leak_free(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pytest.importorskip("mcp")
    monkeypatch.syspath_prepend(str(_PLUGIN_SRC.resolve()))
    server_mod = importlib.import_module("fxapk_mcp.server")

    missing_root = tmp_path / f"missing-{BENIGN_MARKER}"
    rc_refuse = server_mod.main(["--corpus-root", str(missing_root)])
    err_refuse = capsys.readouterr().err
    assert rc_refuse == 2
    assert "fxapk-mcp --corpus-root <local-corpus-dir>" in err_refuse
    assert "fxapk digest <report.json>" in err_refuse
    _assert_no_text_leaks(err_refuse, corpus_root=missing_root)

    valid_root = _make_corpus_dir(tmp_path, "stderr_recovery_valid")

    def _boom(_root: Path) -> Any:
        raise RuntimeError(f"boom-{BENIGN_MARKER}-{valid_root}")

    monkeypatch.setattr(server_mod, "build_server", _boom)
    rc_err = server_mod.main(["--corpus-root", str(valid_root)])
    err_runtime = capsys.readouterr().err
    assert rc_err == 1
    assert "unexpected error" in err_runtime
    assert "fxapk-mcp --corpus-root <local-corpus-dir>" in err_runtime
    _assert_no_text_leaks(err_runtime, corpus_root=valid_root)
