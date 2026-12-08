"""Offline-only, bounded synthetic benchmark for corpus candidate recall and single-run completeness.

Uses existing production interfaces:
- ``fxapk.core.corpus.bridge_cross_view_preview`` for local candidate recall
- ``fxapk.core.apk.load_apk``, ``fxapk.core.pipeline.run``, and
  ``fxapk.commands._shared`` W2-B offline single-run artifact helpers for
  actual single-run output completeness and phase timings.

Boundaries:
- Strictly offline: no network requests, no DNS resolution, no device access,
  no sample execution, and no malware fixtures.
- Generates isolated synthetic data only outside the tracked worktree via
  ``tempfile.TemporaryDirectory``; never reads caller-supplied corpus paths.
- Emits JSON only to stdout so callers can redirect intentionally.
- ``--scheduling-budget`` is a cooperative per-fixture scheduling budget, not
  a preemptive execution cap.
- Bench results are synthetic only and make no claim of real-world recall;
  similarity is review-only and cannot establish sample identity, attribution,
  or alter evidence.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import math
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from fxapk.commands._shared import (
    _acquire_offline_single_run_lock,
    _check_offline_single_run_out_dir,
    _publish_offline_local_artifacts,
    _release_offline_single_run_lock,
    _write_reports,
)
from fxapk.core import corpus as corpus_mod
from fxapk.core import pipeline
from fxapk.core.apk import load_apk
from fxapk.core.models import ANALYSIS_MODE_PASSIVE, AnalysisConfig
from fxapk.core.report_naming import report_base

SCHEMA_VERSION = "fxapk.bench.corpus_recall.v1"
MAX_FIXTURES = 64
MAX_CORPUS_ENTRIES = 256
MAX_TOP_K = 20
MAX_SCHEDULING_BUDGET_SECONDS = 30.0
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TOP_K: tuple[int, ...] = (1, 3, 5)
TOOL_VERSION_FIXTURE = "2.5.0"
RULESET_DIGEST_FIXTURE = "a" * 64


@dataclass(frozen=True, slots=True)
class RecallQueryFixture:
    fixture_id: str
    family: str
    report: dict[str, Any]
    expected_sha256: str | None
    expect_admitted: bool


@dataclass(frozen=True, slots=True)
class SyntheticApkFixture:
    fixture_id: str
    package_name: str
    config_json: str | None


def _synthetic_sha256(label: str) -> str:
    return hashlib.sha256(f"fxapk-synthetic-bench:{label}".encode("utf-8")).hexdigest()


def validate_scheduling_budget(value: float) -> float:
    """Validate a finite positive cooperative scheduling budget in seconds."""
    if isinstance(value, bool) or not math.isfinite(value) or value <= 0.0:
        raise ValueError("scheduling budget must be a finite positive number")
    return min(float(value), MAX_SCHEDULING_BUDGET_SECONDS)


def parse_top_k(raw: str) -> tuple[int, ...]:
    """Parse and bound comma-separated Top-K values deterministically."""
    values: list[int] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        k = int(token)
        if not 1 <= k <= MAX_TOP_K:
            raise ValueError(f"top-k value must be in 1..{MAX_TOP_K}, got {k}")
        if k not in values:
            values.append(k)
    if not values:
        raise ValueError("at least one top-k value is required")
    return tuple(sorted(values))


def _make_static_report(
    fixture_id: str,
    package_name: str,
    finding_ids: tuple[str, ...],
    permissions: tuple[str, ...],
    *,
    im_stacks: tuple[str, ...] = (),
) -> dict[str, Any]:
    sample_sha = _synthetic_sha256(fixture_id)
    return {
        "schema_version": "1.3",
        "package_name": package_name,
        "analysis_status": "complete",
        "completeness": 1.0,
        "findings": [{"id": fid, "severity": "MEDIUM", "title": fid} for fid in finding_ids],
        "endpoints": [],
        "leads": [],
        "meta": {
            "sample_sha256": sample_sha,
            "package_name": package_name,
            "tool_version": TOOL_VERSION_FIXTURE,
            "ruleset_digest": RULESET_DIGEST_FIXTURE,
            "permissions": [f"android.permission.{p}" for p in permissions],
            "sensitive_apis": [fid for fid in finding_ids if fid.startswith("SAPI-")],
            "self_hosted_im_fingerprints": list(im_stacks),
            "uses_cleartext_traffic": False,
        },
    }


def _make_runtime_query_report(
    *,
    runtime_variant: str = "original-runtime",
    capture_quality_variant: str | None = None,
    runtime_apis: tuple[str, ...] = (),
    proto: str | None = None,
    port: int | None = None,
    protocol_shape: str | None = None,
) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    if proto is not None and port is not None:
        rt: dict[str, Any] = {
            "target_attributed": True,
            "proto": proto,
            "ports": [port],
            "state": "established",
            "connection_count": 2,
        }
        enrichment: dict[str, Any] = {"runtime": rt}
        if protocol_shape is not None:
            enrichment["protocol_shape_candidate"] = {
                "evidence_level": "heuristic_candidate",
                "closure_upgrade_allowed": False,
                "target_app_attribution_implied": False,
                "predicted_shape": protocol_shape,
            }
        endpoints.append(
            {
                "kind": "ip",
                "value": "198.51.100.10",
                "evidences": [
                    {
                        "location": "pcap",
                        "scope": "case_evidence",
                        "source": "runtime-pcap",
                    }
                ],
                "enrichment": enrichment,
            }
        )
    capture_quality: dict[str, Any] = {"capture_apk_identity_which": "known"}
    if capture_quality_variant is not None:
        capture_quality["runtime_variant"] = capture_quality_variant
    return {
        "schema_version": "1.3",
        "package_name": "com.example.synthetic.runtime",
        "endpoints": endpoints,
        "meta": {
            "runtime_variant": runtime_variant,
            "runtime_sensitive_apis": list(runtime_apis),
            "capture_quality": capture_quality,
        },
    }


def build_synthetic_recall_suite() -> tuple[list[dict[str, Any]], list[RecallQueryFixture]]:
    """Build deterministic benign synthetic gallery reports and held-out/negative queries."""
    gallery_specs: list[tuple[str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
        (
            "gallery_device_id_heldout",
            "com.example.synthetic.devid.b",
            ("SAPI-IMEI", "SAPI-IMSI", "SAPI-PHONE-NUMBER", "SAPI-LOCATION"),
            ("READ_PHONE_STATE", "ACCESS_FINE_LOCATION"),
            (),
        ),
        (
            "gallery_device_id_train",
            "com.example.synthetic.devid.a",
            ("SAPI-IMEI", "SAPI-SIM-OPERATOR"),
            ("READ_PHONE_STATE",),
            (),
        ),
        (
            "gallery_im_socket_heldout",
            "com.example.synthetic.im.b",
            ("SAPI-CLIPBOARD", "SAPI-INSTALLED-APPS"),
            ("INTERNET", "ACCESS_NETWORK_STATE"),
            ("IM-MQTT-PAHO", "IM-SOCKET-NETTY"),
        ),
        (
            "gallery_im_socket_train",
            "com.example.synthetic.im.a",
            ("SAPI-CLIPBOARD",),
            ("INTERNET",),
            ("IM-XMPP-SMACK",),
        ),
        (
            "gallery_sms_intercept_heldout",
            "com.example.synthetic.sms.b",
            ("SAPI-READ-SMS", "SAPI-SEND-SMS", "SAPI-SMS-INTERCEPT", "PERM-COMBO-SMS-INTERCEPT"),
            ("READ_SMS", "RECEIVE_SMS", "SEND_SMS"),
            (),
        ),
        (
            "gallery_sms_intercept_train",
            "com.example.synthetic.sms.a",
            ("SAPI-READ-SMS", "SAPI-CONTACTS"),
            ("READ_SMS", "READ_CONTACTS"),
            (),
        ),
    ]
    gallery_specs.sort(key=lambda item: item[0])

    gallery_reports = [
        _make_static_report(fid, pkg, findings, perms, im_stacks=stacks)
        for fid, pkg, findings, perms, stacks in gallery_specs
    ]

    queries: list[RecallQueryFixture] = [
        RecallQueryFixture(
            fixture_id="query_device_id_heldout",
            family="device_identity",
            report=_make_runtime_query_report(
                runtime_apis=(
                    "TelephonyManager.getImei",
                    "TelephonyManager.getSubscriberId",
                    "TelephonyManager.getLine1Number",
                    "LocationManager.getLastKnownLocation",
                ),
            ),
            expected_sha256=_synthetic_sha256("gallery_device_id_heldout"),
            expect_admitted=True,
        ),
        RecallQueryFixture(
            fixture_id="query_im_socket_heldout",
            family="im_socket",
            report=_make_runtime_query_report(
                runtime_apis=("ClipboardManager.getPrimaryClip",),
                proto="tcp",
                port=1883,
                protocol_shape="custom_heartbeat_im_c2",
            ),
            expected_sha256=_synthetic_sha256("gallery_im_socket_heldout"),
            expect_admitted=True,
        ),
        RecallQueryFixture(
            fixture_id="query_negative_conflicting_runtime",
            family="negative_non_admitted",
            report=_make_runtime_query_report(
                runtime_variant="original-runtime",
                capture_quality_variant="modified-runtime",
                runtime_apis=("SmsManager.sendTextMessage",),
            ),
            expected_sha256=None,
            expect_admitted=False,
        ),
        RecallQueryFixture(
            fixture_id="query_negative_no_admitted_features",
            family="negative_non_admitted",
            report=_make_runtime_query_report(runtime_apis=()),
            expected_sha256=None,
            expect_admitted=False,
        ),
        RecallQueryFixture(
            fixture_id="query_sms_intercept_heldout",
            family="sms_intercept",
            report=_make_runtime_query_report(
                runtime_apis=("SmsManager.sendTextMessage",),
                proto="tcp",
                port=443,
            ),
            expected_sha256=_synthetic_sha256("gallery_sms_intercept_heldout"),
            expect_admitted=True,
        ),
    ]
    queries.sort(key=lambda item: (item.family, item.fixture_id))
    return gallery_reports, queries


def _pending_recall_row(fixture: RecallQueryFixture, ks: tuple[int, ...]) -> dict[str, Any]:
    return {
        "fixture_id": fixture.fixture_id,
        "family": fixture.family,
        "expect_admitted": fixture.expect_admitted,
        "expected_sha256": fixture.expected_sha256,
        "status": "not_evaluated",
        "reason": "scheduling_budget_exceeded",
        "candidates_returned": 0,
        "rank": None,
        "hits_at_k": {str(k): None for k in ks},
        "duration_ms": None,
    }


def _summarize_group(group: list[dict[str, Any]], ks: tuple[int, ...]) -> dict[str, Any]:
    planned = len(group)
    evaluated = sum(1 for item in group if item["status"] == "evaluated")
    unevaluated = planned - evaluated
    pending_budget = sum(1 for item in group if item["reason"] == "scheduling_budget_exceeded")

    pos_group = [item for item in group if item["expected_sha256"] is not None]
    eval_pos_group = [item for item in pos_group if item["status"] == "evaluated"]
    pos_planned = len(pos_group)
    pos_evaluated = len(eval_pos_group)
    pos_missing = pos_planned - pos_evaluated

    recall_at_k: dict[str, dict[str, Any]] = {}
    for k in ks:
        key = str(k)
        hits = sum(1 for item in eval_pos_group if item["hits_at_k"][key] is True)
        recall_at_k[key] = {
            "hits": hits,
            "denominator": pos_evaluated,
            "rate": round(hits / pos_evaluated, 4) if pos_evaluated > 0 else None,
        }

    neg_group = [item for item in group if item["expected_sha256"] is None]
    neg_evaluated = sum(1 for item in neg_group if item["status"] == "evaluated")
    neg_pending = sum(1 for item in neg_group if item["reason"] == "scheduling_budget_exceeded")
    neg_not_admitted = len(neg_group) - neg_evaluated - neg_pending

    measured = [float(item["duration_ms"]) for item in group if item["duration_ms"] is not None]
    total_ms = round(sum(measured), 3) if measured else None
    mean_ms = round(sum(measured) / len(measured), 3) if measured else None

    return {
        "coverage": {
            "planned": planned,
            "evaluated": evaluated,
            "unevaluated": unevaluated,
        },
        "pending_budget_count": pending_budget,
        "positives_planned": pos_planned,
        "positives_evaluated": pos_evaluated,
        "positives_missing": pos_missing,
        "recall_at_k": recall_at_k,
        "negatives": {
            "planned": len(neg_group),
            "evaluated": neg_evaluated,
            "not_admitted": neg_not_admitted,
            "pending_budget": neg_pending,
        },
        "total_ms": total_ms,
        "mean_ms": mean_ms,
    }


def _summarize_recall_rows(
    rows: list[dict[str, Any]],
    ks: tuple[int, ...],
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    by_family: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_family.setdefault(str(row["family"]), []).append(row)

    families_summary: dict[str, dict[str, Any]] = {
        family: _summarize_group(by_family[family], ks) for family in sorted(by_family)
    }
    aggregate = _summarize_group(rows, ks)
    aggregate["families_count"] = len(families_summary)
    return families_summary, aggregate


def run_candidate_recall_benchmark(
    *,
    ks: tuple[int, ...] = DEFAULT_TOP_K,
    scheduling_budget_s: float = MAX_SCHEDULING_BUDGET_SECONDS,
) -> dict[str, Any]:
    """Run bounded offline synthetic candidate recall benchmark via ``bridge_cross_view_preview``."""
    gallery, queries = build_synthetic_recall_suite()
    return _run_suite(gallery, queries, ks, scheduling_budget_s)


def _run_suite(
    gallery_reports: list[dict[str, Any]],
    queries: list[RecallQueryFixture],
    ks: tuple[int, ...],
    scheduling_budget_s: float,
) -> dict[str, Any]:
    if not ks or any(not 1 <= k <= MAX_TOP_K for k in ks):
        raise ValueError(f"top-k values must be within 1..{MAX_TOP_K}")
    bounded_budget = validate_scheduling_budget(scheduling_budget_s)
    max_k = max(ks)

    if len(queries) > MAX_FIXTURES or len(gallery_reports) > MAX_CORPUS_ENTRIES:
        raise ValueError("synthetic suite exceeds benchmark bounds")

    t_start = time.perf_counter()
    truncated = False
    query_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="fxapk-bench-recall-") as tmp:
        tmp_path = Path(tmp).resolve(strict=True)
        active_corpus = tmp_path / "synthetic_corpus"
        active_corpus.mkdir(parents=True, exist_ok=True)
        for idx, report in enumerate(gallery_reports):
            raw_text = json.dumps(report, ensure_ascii=False, sort_keys=True, allow_nan=False)
            corpus_mod.add_report(active_corpus, report, raw_text, case_id=f"SYNTH-{idx:03d}")

        queries_dir = tmp_path / "queries"
        queries_dir.mkdir(parents=True, exist_ok=True)

        for idx, fixture in enumerate(queries):
            if time.perf_counter() - t_start >= bounded_budget:
                truncated = True
                for pending in queries[idx:]:
                    query_rows.append(_pending_recall_row(pending, ks))
                break

            query_path = queries_dir / f"{fixture.fixture_id}.json"
            query_bytes = json.dumps(
                fixture.report, ensure_ascii=False, sort_keys=True, allow_nan=False
            ).encode("utf-8")
            if len(query_bytes) > MAX_INPUT_BYTES:
                raise ValueError("synthetic query exceeds input byte budget")
            query_path.write_bytes(query_bytes)

            q_t0 = time.perf_counter()
            preview = corpus_mod.bridge_cross_view_preview(
                active_corpus,
                query_path,
                limit=max_k,
                use_stored_reports=False,
            )
            duration_ms = round((time.perf_counter() - q_t0) * 1000.0, 3)

            status = str(preview.get("status", "not_evaluated"))
            reason = preview.get("reason")
            raw_candidates = preview.get("candidates")
            candidates = raw_candidates if isinstance(raw_candidates, list) else []
            ranked_ids = [
                str(item["corpus_id"])
                for item in candidates
                if isinstance(item, dict) and isinstance(item.get("corpus_id"), str)
            ]

            rank: int | None = None
            if status == "evaluated" and fixture.expected_sha256 is not None:
                if fixture.expected_sha256 in ranked_ids:
                    rank = ranked_ids.index(fixture.expected_sha256) + 1
                hits_at_k: dict[str, bool | None] = {
                    str(k): bool(rank is not None and rank <= k) for k in ks
                }
            else:
                hits_at_k = {str(k): None for k in ks}

            query_rows.append(
                {
                    "fixture_id": fixture.fixture_id,
                    "family": fixture.family,
                    "expect_admitted": fixture.expect_admitted,
                    "expected_sha256": fixture.expected_sha256,
                    "status": status,
                    "reason": str(reason) if isinstance(reason, str) else None,
                    "candidates_returned": len(ranked_ids),
                    "rank": rank,
                    "hits_at_k": hits_at_k,
                    "duration_ms": duration_ms,
                }
            )

    families_summary, aggregate = _summarize_recall_rows(query_rows, ks)
    aggregate["truncated"] = truncated
    return {
        "corpus_mode": "isolated_synthetic",
        "top_k": list(ks),
        "selection_order": "deterministic_sorted_by_family_and_fixture_id",
        "families": families_summary,
        "aggregate": aggregate,
        "queries": query_rows,
    }


PAIRED_ARMS = ("no_channels", "api_only", "transport_only", "both_channels")


def run_paired_benchmark(ks: tuple[int, ...], scheduling_budget_s: float) -> dict[str, Any]:
    """Compare four evidence masks on identical fixed synthetic targets; no fitting or tuning."""
    gallery, fixtures = build_synthetic_recall_suite()
    positives = [q for q in fixtures if q.expected_sha256 is not None]
    queries: list[RecallQueryFixture] = []
    for fixture in positives:
        for arm in PAIRED_ARMS:
            report = dict(fixture.report)
            if arm not in ("api_only", "both_channels"):
                report["meta"] = {**report["meta"], "runtime_sensitive_apis": []}
            if arm not in ("transport_only", "both_channels"):
                report["endpoints"] = []
            queries.append(
                replace(fixture, fixture_id=f"{fixture.fixture_id}-{arm}", report=report)
            )

    rows = _run_suite(gallery, queries, ks, scheduling_budget_s)["queries"]
    by_id = {row["fixture_id"]: row for row in rows}
    complete = []
    for q in positives:
        group = [by_id[f"{q.fixture_id}-{arm}"] for arm in PAIRED_ARMS]
        if all(row["reason"] != "scheduling_budget_exceeded" for row in group):
            complete.append(group)
    arms: dict[str, Any] = {}
    for index, arm in enumerate(PAIRED_ARMS):
        runs = [group[index] for group in complete]
        hits = {str(k): sum(r["hits_at_k"][str(k)] is True for r in runs) for k in ks}
        arms[arm] = {
            "denominator": len(positives),
            "evaluated": sum(r["status"] == "evaluated" for r in runs),
            "hits": hits,
            "recall": {k: v / len(positives) if positives else None for k, v in hits.items()},
        }
    return {
        "synthetic_only": True,
        "scope": "fixed synthetic queries; no model fitted and no independent real-world validation",
        "review_only": True,
        "training_performed": False,
        "independent_training_holdout_verified": False,
        "planned_pairs": len(positives),
        "complete_pairs": len(complete),
        "incomplete_pairs": len(positives) - len(complete),
        "denominator_policy": "all planned groups; incomplete groups and non-admissions contribute no hits",
        "arms": arms,
    }


def _write_synthetic_apk(path: Path, fixture: SyntheticApkFixture) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", f'<manifest package="{fixture.package_name}"/>')
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 200)
        if fixture.config_json is not None:
            zf.writestr("assets/config.json", fixture.config_json)


def build_synthetic_apk_fixtures() -> list[SyntheticApkFixture]:
    """Build deterministic benign synthetic APK fixtures using reserved .invalid hosts."""
    fixtures = [
        SyntheticApkFixture(
            fixture_id="synthetic_basic_config",
            package_name="com.example.synthetic.basic",
            config_json='{"api":"https://api.example.invalid/v1"}',
        ),
        SyntheticApkFixture(
            fixture_id="synthetic_minimal_empty",
            package_name="com.example.synthetic.empty",
            config_json=None,
        ),
    ]
    fixtures.sort(key=lambda item: item.fixture_id)
    return fixtures


def _pending_single_run_row(fixture: SyntheticApkFixture) -> dict[str, Any]:
    return {
        "fixture_id": fixture.fixture_id,
        "status": "not_evaluated",
        "reason": "scheduling_budget_exceeded",
        "offline": True,
        "with_offline_artifacts": True,
        "analysis_status": None,
        "delivery_ok": None,
        "publish_ok": None,
        "artifacts": None,
        "letters_dir_present": None,
        "completeness": None,
        "phase_timings_ms": None,
    }


def run_single_run_benchmark(
    *,
    scheduling_budget_s: float = MAX_SCHEDULING_BUDGET_SECONDS,
) -> dict[str, Any]:
    """Measure actual offline single-run output completeness and phase timings (W2-B opt-in)."""
    bounded_budget = validate_scheduling_budget(scheduling_budget_s)
    fixtures = build_synthetic_apk_fixtures()
    t_start = time.perf_counter()
    truncated = False
    runs: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="fxapk-bench-single-") as tmp:
        tmp_path = Path(tmp).resolve(strict=True)
        for idx, fixture in enumerate(fixtures):
            if time.perf_counter() - t_start >= bounded_budget:
                truncated = True
                for pending in fixtures[idx:]:
                    runs.append(_pending_single_run_row(pending))
                break

            apk_path = tmp_path / f"{fixture.fixture_id}.apk"
            out_dir = tmp_path / f"out_{fixture.fixture_id}"
            _write_synthetic_apk(apk_path, fixture)

            formats = ["html", "json"]
            config = AnalysisConfig(
                online=False,
                out_dir=str(out_dir),
                formats=formats,
                mode=ANALYSIS_MODE_PASSIVE,
                flutter="off",
            )

            t0 = time.perf_counter()
            ctx = load_apk(str(apk_path), config)
            t1 = time.perf_counter()
            report = pipeline.run(ctx, config)  # type: ignore[arg-type]
            t2 = time.perf_counter()

            base = report_base(str(apk_path), ctx.package_name or "")
            conflict = _check_offline_single_run_out_dir(out_dir, formats, base)
            if conflict is not None:
                raise RuntimeError(f"isolated output directory conflict: {conflict}")
            lock_dir, lock_err = _acquire_offline_single_run_lock(out_dir)
            if lock_err is not None or lock_dir is None:
                raise RuntimeError(f"isolated output lock failed: {lock_err}")
            try:
                accepted_sink: list[tuple[dict[str, Any], bytes]] = []
                delivery = _write_reports(
                    report,
                    out_dir,
                    formats,
                    base,
                    exclusive=True,
                    accepted_json_sink=accepted_sink,
                )
                t3 = time.perf_counter()
                accepted_dict = accepted_sink[0][0] if accepted_sink else None
                accepted_bytes = accepted_sink[0][1] if accepted_sink else None
                publish_ok = _publish_offline_local_artifacts(
                    report,
                    out_dir,
                    accepted_report_dict=accepted_dict,
                    accepted_report_bytes=accepted_bytes,
                )
                t4 = time.perf_counter()
            finally:
                _release_offline_single_run_lock(lock_dir)

            artifacts = {
                "report_json": (out_dir / f"{base}.json").is_file(),
                "report_html": (out_dir / f"{base}.html").is_file(),
                "sha256_sidecar": (out_dir / f"{base}.sha256").is_file(),
                "digest_json": (out_dir / "digest.json").is_file(),
                "provider_plan_json": (out_dir / "provider-plan.json").is_file(),
            }
            required_present = sum(1 for present in artifacts.values() if present)
            required_total = len(artifacts)
            runs.append(
                {
                    "fixture_id": fixture.fixture_id,
                    "status": "evaluated",
                    "reason": None,
                    "offline": True,
                    "with_offline_artifacts": True,
                    "analysis_status": str(report.analysis_status),
                    "delivery_ok": not delivery.blocks_success(),
                    "publish_ok": bool(publish_ok),
                    "artifacts": artifacts,
                    "letters_dir_present": (out_dir / "letters").is_dir(),
                    "completeness": {
                        "present": required_present,
                        "total": required_total,
                        "ratio": round(required_present / required_total, 4),
                    },
                    "phase_timings_ms": {
                        "load_apk_ms": round((t1 - t0) * 1000.0, 3),
                        "pipeline_run_ms": round((t2 - t1) * 1000.0, 3),
                        "write_reports_ms": round((t3 - t2) * 1000.0, 3),
                        "publish_offline_artifacts_ms": round((t4 - t3) * 1000.0, 3),
                        "total_ms": round((t4 - t0) * 1000.0, 3),
                    },
                }
            )

    evaluated_runs = [r for r in runs if r["status"] == "evaluated"]
    total_present = sum(int(r["completeness"]["present"]) for r in evaluated_runs)
    total_required = sum(int(r["completeness"]["total"]) for r in evaluated_runs)
    total_ms = (
        round(sum(float(r["phase_timings_ms"]["total_ms"]) for r in evaluated_runs), 3)
        if evaluated_runs
        else None
    )
    return {
        "fixtures_planned": len(fixtures),
        "fixtures_evaluated": len(evaluated_runs),
        "fixtures_unevaluated": len(fixtures) - len(evaluated_runs),
        "truncated": truncated,
        "aggregate": {
            "artifacts_present": total_present,
            "artifacts_total": total_required,
            "completeness_ratio": round(total_present / total_required, 4)
            if total_required
            else None,
            "total_ms": total_ms,
        },
        "runs": runs,
    }


def run_benchmark(
    *,
    ks: tuple[int, ...] = DEFAULT_TOP_K,
    scheduling_budget_s: float = MAX_SCHEDULING_BUDGET_SECONDS,
    include_single_run: bool = True,
) -> dict[str, Any]:
    """Run the complete bounded offline synthetic benchmark and return a JSON-serializable dict."""
    bounded_budget = validate_scheduling_budget(scheduling_budget_s)
    recall = run_candidate_recall_benchmark(
        ks=ks,
        scheduling_budget_s=bounded_budget,
    )
    single_run = (
        run_single_run_benchmark(scheduling_budget_s=bounded_budget)
        if include_single_run
        else {"skipped": True}
    )
    return {
        "schema": SCHEMA_VERSION,
        "synthetic_only": True,
        "offline_only": True,
        "review_only": True,
        "attribution_established": False,
        "evidence_mutated": False,
        "disclaimer": (
            "Synthetic offline benchmark only; makes no claim of real-world recall. "
            "Similarity is review-only and cannot establish attribution, sample identity, "
            "or alter evidence."
        ),
        "bounds": {
            "max_fixtures": MAX_FIXTURES,
            "max_corpus_entries": MAX_CORPUS_ENTRIES,
            "max_top_k": MAX_TOP_K,
            "scheduling_budget_seconds": bounded_budget,
            "scheduling_budget_note": (
                "cooperative per-fixture scheduling budget, not a preemptive execution cap"
            ),
            "max_input_bytes": MAX_INPUT_BYTES,
            "max_output_bytes": MAX_OUTPUT_BYTES,
        },
        "candidate_recall": recall,
        "single_run": single_run,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Offline-only bounded synthetic benchmark for corpus candidate recall and "
            "single-run offline artifact completeness (emits JSON to stdout)."
        )
    )
    parser.add_argument(
        "--top-k",
        default="1,3,5",
        help=f"Comma-separated Top-K values (1..{MAX_TOP_K}; default: 1,3,5).",
    )
    parser.add_argument(
        "--scheduling-budget",
        type=float,
        default=MAX_SCHEDULING_BUDGET_SECONDS,
        help=(
            "Cooperative per-fixture scheduling budget per stage in seconds "
            f"(not a preemptive execution cap; cap: {MAX_SCHEDULING_BUDGET_SECONDS})."
        ),
    )
    parser.add_argument(
        "--skip-single-run",
        action="store_true",
        help="Skip synthetic single-run APK completeness/timing benchmark.",
    )
    parser.add_argument(
        "--paired", action="store_true", help="Include synthetic four-arm ablations."
    )
    args = parser.parse_args(argv)

    try:
        ks = parse_top_k(args.top_k)
        with contextlib.redirect_stdout(io.StringIO()):
            result = run_benchmark(
                ks=ks,
                scheduling_budget_s=args.scheduling_budget,
                include_single_run=not bool(args.skip_single_run),
            )
            if args.paired:
                result["paired"] = run_paired_benchmark(ks, args.scheduling_budget)
        encoded = (json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode(
            "utf-8"
        )
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise ValueError("benchmark output exceeds maximum byte budget")
        sys.stdout.write(encoded.decode("utf-8"))
    except (OSError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"bench_corpus_recall error: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
