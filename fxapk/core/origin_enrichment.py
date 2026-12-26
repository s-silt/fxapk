"""Use the existing bounded batch enrichment core helpers directly (no CLI stdout capture)."""
from __future__ import annotations

import csv
import hashlib
import json
import logging
import os
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from uuid import uuid4

from fxapk.core import batch_enrich as _batch
from fxapk.core import enrichment_recovery as _recovery
from fxapk.core.enrichment_coverage import build_coverage
from fxapk.core.enrichment_profiles import configuration_issues, select_enrichers
from fxapk.core.json_io import SMALL_JSON_MAX_BYTES, load_json_file, loads_bounded, read_bytes_bounded
from fxapk.core.models import ANALYSIS_MODE_PASSIVE
from fxapk.core.response_evidence import verify_retention

logger = logging.getLogger(__name__)

_BUDGET_SCHEMA = "enrichment-budget-1"
_MAX_ORIGIN_BATCH_TARGETS = 6


def _write_csv(rows: list[dict[str, str]], columns: list[str], path: Path) -> None:
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.{uuid4().hex}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns)
            writer.writeheader()
            for row in rows:
                writer.writerow({column: row.get(column, "") for column in columns})
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError as exc:
            logger.debug("[origin-enrich] failed to remove temp csv %s: %s", tmp.name, type(exc).__name__)
        raise


def _append_ndjson(records: list[dict[str, Any]], path: Path) -> None:
    with open(path, "ab+") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell():
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) != b"\n":
                handle.write(b"\n")
        for record in records:
            handle.write(
                json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False).encode("utf-8") + b"\n"
            )


def _rebuild_csv_from_ledger(
    ndjson_path: Path, csv_path: Path, warnings_out: list[str]
) -> int | None:
    if not ndjson_path.exists():
        return None
    scan = _batch.scan_ledger(ndjson_path)
    warnings_out.extend(scan.limit_warnings)
    _write_csv(_batch.records_to_csv_rows(scan.records), _batch.csv_columns(scan.records), csv_path)
    return scan.bad_lines


def _has_coverage_gaps(value: object) -> bool:
    if isinstance(value, dict):
        if "coverage_complete" in value and value["coverage_complete"] is not True:
            return True
        if any(
            (key.endswith("_status") and isinstance(item, str) and item.startswith("failed"))
            or ((key == "truncated" or key.endswith("_truncated")) and item is True)
            for key, item in value.items()
        ):
            return True
        return any(_has_coverage_gaps(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_coverage_gaps(item) for item in value)
    return False


def _load_approved_budget(
    path: Path, *, case_id: str, target_sha: str, providers: list[str]
) -> tuple[dict[str, int], str] | None:
    try:
        raw = read_bytes_bounded(path, SMALL_JSON_MAX_BYTES)
        data = loads_bounded(raw.decode("utf-8"))
    except (OSError, ValueError):
        return None
    if (
        not isinstance(data, dict)
        or data.get("schema") != _BUDGET_SCHEMA
        or data.get("case_id") != case_id
        or data.get("target_list_sha256") != target_sha
        or data.get("providers") != providers
    ):
        return None
    approved = data.get("approved_units")
    if not isinstance(approved, dict) or sorted(approved) != providers:
        return None
    if any(type(value) is not int or value < 0 for value in approved.values()):
        return None
    return dict(approved), hashlib.sha256(raw).hexdigest()


def _ledger_stamp(path: Path) -> tuple[int, int] | None:
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_size, info.st_mtime_ns


def _execute_origin_batch(
    *,
    target_file: Path,
    destination: Path,
    dry_run: bool,
    max_targets: int,
    stage: str,
    providers: str,
    credential_slot: int,
    case_id: str,
    retain_responses: bool,
) -> dict[str, Any]:
    """Run bounded passive batch enrichment using core logic functions and return summary dict."""
    from fxapk.core.registry import discover_enrichers

    if max_targets > _batch.MAX_BATCH_TARGETS:
        raise ValueError("max_targets_exceeds_limit")
    target_bytes = target_file.read_bytes()
    raw = target_bytes.decode("utf-8")
    targets, skipped = _batch.parse_targets(raw)
    if not targets:
        raise ValueError("no_parseable_targets")

    csv_path = destination / "enrich.csv"
    ndjson_path = destination / "enrich.ndjson"
    scope_path = destination / "enrichment-scope.json"
    budget_path = destination / "enrichment-budget.json"
    target_sha = hashlib.sha256(target_bytes).hexdigest()

    if scope_path.exists():
        scope = load_json_file(scope_path, limit=SMALL_JSON_MAX_BYTES)
        if not isinstance(scope, dict) or scope.get("schema") != "enrichment-scope-1" or scope.get("case_id") != case_id:
            raise ValueError("case_scope_mismatch")
    elif case_id and ndjson_path.exists():
        raise ValueError("legacy_ledger_has_no_case_binding")

    # case_close_strict 源只在 case close / enrich batch 运行，不进 origin-check 的富化入口。
    enrichers = [e for e in discover_enrichers()
                 if getattr(e, "active", False) is False and not getattr(e, "case_close_strict", False)]
    enrichers = select_enrichers(enrichers, stage, providers)
    for enricher in enrichers:
        if retain_responses:
            enricher.raw_response_dir = destination / "raw-responses"
        if enricher.name in {"quake", "daydaymap", "daydaymap_profile"}:
            enricher.credential_slot = credential_slot

    config_issues = configuration_issues(enrichers, os.environ)
    completed: dict[str, set[str]] = {}
    planned_stamp = _ledger_stamp(ndjson_path)

    eligible = [target for target in targets if _batch.pending_enrichers(target, enrichers, os.environ)]
    pending = [target for target in eligible if _batch.pending_enrichers(target, enrichers, os.environ, completed)]
    capped = pending[:max_targets]
    over_cap = len(pending) - len(capped)

    budget = _batch.estimate_budget(targets, enrichers, os.environ, completed)
    provider_names = sorted(str(e.name) for e in enrichers)
    summary: dict[str, Any] = {
        "case_id": case_id,
        "raw_response_retention": retain_responses,
        "targets_in_list": len(targets),
        "skipped_unparseable": skipped,
        "no_configured_provider_skipped": len(targets) - len(eligible),
        "already_done_skipped": len(eligible) - len(pending),
        "will_process": len(capped),
        "over_max_targets": over_cap,
        "estimated_requests": _batch.budget_total(budget),
        "stage": stage,
        "selected_providers": [e.name for e in enrichers],
        "resume_complete": True,
        "ledger_bad_lines_skipped": 0,
        "safe_to_execute": not config_issues,
        "configuration_issues": config_issues,
        "budget_reliable": True,
        "budget": [
            {
                "provider": line.provider,
                "status": line.status,
                "targets": line.targets,
                "request_units_per_target": line.request_units,
                "estimated_requests": (
                    line.requests if line.requests is not None else line.targets * line.request_units
                ),
                **({"reason": line.reason} if line.reason else {}),
            }
            for line in budget
        ],
    }

    if dry_run:
        summary["dry_run"] = True
        return summary

    if config_issues:
        raise ValueError("configuration_issues")

    def _write_coverage() -> None:
        scan = _batch.scan_ledger(ndjson_path)
        coverage = build_coverage(targets, enrichers, scan.records, os.environ, case_id=case_id)
        if retain_responses:
            observed = [
                state
                for row in coverage["targets"]
                for state in row["source_status"].values()
                if state["status"] in {"hit", "no_record", "failed"}
            ]
            archive_checks = [verify_retention(state.get("raw_response_evidence"), destination) for state in observed]
            coverage["response_archive_complete"] = bool(observed) and all(archive_checks)
            summary["response_archive_complete"] = coverage["response_archive_complete"]
            summary["completed_with_gaps"] = bool(summary.get("completed_with_gaps")) or not coverage[
                "response_archive_complete"
            ]
        coverage["target_list_sha256"] = target_sha
        target_keys = {(target.value, target.kind) for target in targets}
        gap_categories = _recovery.summarize_gaps(
            [record for record in scan.records if (record.get("target"), record.get("kind")) in target_keys],
            provider_names=frozenset(coverage["providers"]),
        )
        coverage["gap_categories"] = gap_categories
        coverage["gap_total"] = sum(gap_categories.values())
        summary["gap_categories"] = gap_categories
        summary["gap_total"] = coverage["gap_total"]
        loaded = _load_approved_budget(budget_path, case_id=case_id, target_sha=target_sha, providers=provider_names)
        if loaded is None:
            coverage["request_budget"] = {"provenance": "missing"}
        else:
            approved_units, budget_sha = loaded
            try:
                spent: dict[str, int] | None = _recovery.consumed_units(scan.records, targets, enrichers)
                unsettled: dict[str, int] | None = _recovery.unsettled_units(
                    _recovery.load_reservations(
                        destination / _recovery.RESERVATIONS_NAME,
                        _recovery.budget_binding(case_id, target_sha, budget_sha),
                        enrichers,
                    ),
                    scan.records,
                    enrichers,
                )
            except (OSError, ValueError):
                spent = unsettled = None
            ledger_ok = scan.resume_complete and scan.bad_lines == 0
            request_budget: dict[str, Any] = {
                "provenance": (
                    "reservation_ledger_unverified"
                    if unsettled is None
                    else "locally_consistent"
                    if ledger_ok
                    else "ledger_unverified"
                ),
                "authority": "unsigned_local_record",
                "budget_relpath": budget_path.name,
                "budget_sha256": budget_sha,
                "approved_units": approved_units,
                **({"consumed_units_upper_bound": spent} if spent is not None else {}),
            }
            if spent is not None and unsettled is not None:
                request_budget["reserved_unsettled_units"] = unsettled
                request_budget["remaining_units"] = {
                    name: max(0, approved_units[name] - spent[name] - unsettled[name]) for name in approved_units
                }
            coverage["request_budget"] = request_budget
        coverage["ledger_complete"] = scan.resume_complete and scan.bad_lines == 0
        coverage["ledger_bad_lines"] = scan.bad_lines
        if not coverage["ledger_complete"]:
            coverage["coverage_complete"] = False
        destination.mkdir(parents=True, exist_ok=True)
        receipt_id = uuid4().hex
        selected_values = {target.value for target in targets}
        snapshot = "".join(
            json.dumps(record, ensure_ascii=False) + "\n"
            for record in scan.records
            if record.get("target") in selected_values
        ).encode("utf-8")
        snapshot_path = destination / f"records-{receipt_id}.ndjson"
        with snapshot_path.open("xb") as stream:
            stream.write(snapshot)
        coverage["ledger_relpath"] = snapshot_path.name
        coverage["ledger_sha256"] = hashlib.sha256(snapshot).hexdigest()
        path = destination / f"coverage-{receipt_id}.json"
        with path.open("x", encoding="utf-8") as stream:
            json.dump(coverage, stream, ensure_ascii=False, indent=2)
        summary["coverage"] = path.name
        summary["coverage_complete"] = coverage["coverage_complete"]
        summary["completed_with_gaps"] = bool(summary.get("completed_with_gaps")) or not coverage["coverage_complete"]

    with ExitStack() as locks:
        destination.mkdir(parents=True, exist_ok=True)
        locks.enter_context(_recovery.output_lock(destination))
        if _ledger_stamp(ndjson_path) != planned_stamp:
            raise ValueError("ledger_changed_concurrently")

        if case_id:
            if not scope_path.exists():
                with scope_path.open("x", encoding="utf-8") as stream:
                    json.dump({"schema": "enrichment-scope-1", "case_id": case_id}, stream, ensure_ascii=False)
            if not budget_path.exists():
                approved_now = dict.fromkeys(provider_names, 0)
                for line in budget:
                    if line.status == "would_query":
                        approved_now[line.provider] = (
                            line.requests if line.requests is not None else line.targets * line.request_units
                        )
                with budget_path.open("x", encoding="utf-8") as stream:
                    json.dump(
                        {
                            "schema": _BUDGET_SCHEMA,
                            "case_id": case_id,
                            "target_list_sha256": target_sha,
                            "providers": provider_names,
                            "approved_units": approved_now,
                        },
                        stream,
                        ensure_ascii=False,
                        sort_keys=True,
                    )
                has_preexisting_ledger = isinstance(planned_stamp, tuple) and planned_stamp[0] > 0
                if not has_preexisting_ledger:
                    fresh = _load_approved_budget(
                        budget_path, case_id=case_id, target_sha=target_sha, providers=provider_names
                    )
                    if fresh is None:
                        raise OSError("approved_budget_unreadable")
                    journal_path = destination / _recovery.RESERVATIONS_NAME
                    _recovery.init_reservation_journal(
                        journal_path, _recovery.budget_binding(case_id, target_sha, fresh[1])
                    )

        rebuild_warnings: list[str] = []
        if not capped:
            summary["dry_run"] = False
            bad_lines = _rebuild_csv_from_ledger(ndjson_path, csv_path, rebuild_warnings)
            if rebuild_warnings:
                summary["ledger_limit_warnings"] = rebuild_warnings
            if bad_lines is None:
                summary["csv_rebuilt"] = False
            else:
                summary["csv_rebuilt"] = True
                summary["ledger_bad_lines_skipped"] = bad_lines
                summary["csv"] = csv_path.name
                summary["ndjson"] = ndjson_path.name
            _write_coverage()
            return summary

        run_journal = destination / _recovery.RESERVATIONS_NAME
        run_binding: dict[str, str] | None = None
        run_id = ""
        try:
            run_journal.stat()
            journal_exists = True
        except FileNotFoundError:
            journal_exists = False
        if journal_exists:
            run_loaded = (
                _load_approved_budget(budget_path, case_id=case_id, target_sha=target_sha, providers=provider_names)
                if case_id
                else None
            )
            if run_loaded is None:
                raise ValueError("budget_scope_mismatch")
            run_binding = _recovery.budget_binding(case_id, target_sha, run_loaded[1])
            run_id = uuid4().hex
            _recovery.append_normal_run_event(run_journal, run_binding, "begin", run_id)

        records = _batch.enrich_targets(
            capped,
            enrichers,
            mode=ANALYSIS_MODE_PASSIVE,
            env=os.environ,
            completed=completed,
            on_record=lambda record: _append_ndjson([record], ndjson_path),
        )
        if run_binding is not None:
            if records or ndjson_path.exists():
                _recovery.fsync_path(ndjson_path)
            _recovery.append_normal_run_event(run_journal, run_binding, "end", run_id)
        bad_lines = _rebuild_csv_from_ledger(ndjson_path, csv_path, rebuild_warnings)

        summary["dry_run"] = False
        summary["processed"] = len({record["target"] for record in records})
        outcomes: dict[str, Counter[str]] = {}
        for record in records:
            for provider, status in record.get("source_status", {}).items():
                outcomes.setdefault(provider, Counter())[status["status"]] += 1
        summary["source_outcomes"] = {p: dict(c) for p, c in sorted(outcomes.items())}
        summary["completed_with_gaps"] = any(
            any(status in c for status in ("failed", "skipped", "disabled")) for c in outcomes.values()
        ) or any(
            _has_coverage_gaps(data) for r in records for data in r.get("enrichment", {}).values()
        )
        summary["ledger_bad_lines_skipped"] = bad_lines or 0
        if rebuild_warnings:
            summary["ledger_limit_warnings"] = rebuild_warnings
        summary["csv"] = csv_path.name
        summary["ndjson"] = ndjson_path.name
        _write_coverage()
        return summary


def enrich_origin_candidates(check: dict[str, Any], directory: Path, providers: str) -> dict[str, Any]:
    targets = list(
        dict.fromkeys(
            str(value)
            for value in (
                check["reference"]["host"],
                check["candidate"]["host"],
                check["candidate"].get("connect_ip"),
                *(row.get("connected_ip") for row in check["observations"].values()),
            )
            if value
        )
    )
    target_file = directory / "enrichment-targets.txt"
    target_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    result: dict[str, Any] = {"status": "not_requested", "targets": targets, "records": [], "coverage": None}
    if not providers.strip():
        return result
    destination = directory / "enrichment"
    for dry_run in (True, False):
        try:
            summary = _execute_origin_batch(
                target_file=target_file,
                destination=destination,
                dry_run=dry_run,
                max_targets=_MAX_ORIGIN_BATCH_TARGETS,
                stage="all",
                providers=providers,
                credential_slot=0,
                case_id=check["case_id"],
                retain_responses=True,
            )
        except (OSError, ValueError) as exc:
            result.update(status="failed", error_type=type(exc).__name__)
            return result
        filename = "enrichment-plan.json" if dry_run else "enrichment-summary.json"
        (directory / filename).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        if dry_run:
            if not summary.get("safe_to_execute") or summary.get("over_max_targets"):
                result.update(status="blocked_by_existing_budget_or_configuration", plan=summary)
                return result
            continue
        directory_resolved = directory.resolve()
        destination_resolved = destination.resolve()
        raw_coverage = Path(str(summary["coverage"]))
        coverage_path = (
            raw_coverage.resolve()
            if raw_coverage.is_absolute()
            else (destination_resolved / raw_coverage).resolve()
        )
        if not coverage_path.is_relative_to(destination_resolved):
            raise ValueError("Coverage receipt escaped output")
        coverage = json.loads(coverage_path.read_bytes())
        if coverage["case_id"] != check["case_id"]:
            raise ValueError("Coverage case mismatch")
        records_path = (destination_resolved / coverage["ledger_relpath"]).resolve()
        if not records_path.is_relative_to(destination_resolved):
            raise ValueError("Enrichment records escaped output")
        raw = records_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != coverage["ledger_sha256"]:
            raise ValueError("Enrichment records hash mismatch")
        complete = (
            coverage["coverage_complete"]
            and coverage.get("response_archive_complete") is True
            and not summary.get("completed_with_gaps")
        )
        result.update(
            status="complete" if complete else "partial",
            coverage=coverage,
            coverage_relpath=coverage_path.relative_to(directory_resolved).as_posix(),
            records=[json.loads(line) for line in raw.splitlines() if line.strip()],
        )
    return result
