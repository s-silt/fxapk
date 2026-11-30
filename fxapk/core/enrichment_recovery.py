"""Explicit, budgeted recovery for sequential passive batches.

At most one extra adapter call per provider per batch. Every attempt is persisted
before recovery; authentication, credit and unknown errors are never retried.
"""
from __future__ import annotations

import copy
import json
import math
import os
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from fxapk.core import batch_enrich as batch
from fxapk.core.json_io import read_bytes_bounded

TRANSIENT_ERRORS = frozenset({"rate_limited", "local_rate_limit", "timeout", "dns_resolution_failed"})


def recovery_budget(lines: Sequence[batch.BudgetLine], enrichers: Sequence[object]) -> dict[str, int]:
    """Upper bound includes auxiliary HTTP requests of a single recovery call."""
    pending = {line.provider for line in lines if line.status == "would_query"}
    result = {}
    for enricher in enrichers:
        name = str(getattr(enricher, "name", ""))
        if name in pending:
            by_kind = getattr(enricher, "request_budget_by_kind", {})
            result[name] = max(1, int(getattr(enricher, "request_budget", 1)), *by_kind.values())
    return result


def enrich_with_recovery(
    targets: Sequence[batch.Target], enrichers: Sequence[object], *,
    mode: str, env: Mapping[str, str], completed: Mapping[str, set[str]],
    on_record: Callable[[dict[str, Any]], None], retry_delay: float = 15,
    provider_interval: float = 2,
) -> list[dict[str, Any]]:
    for value, lower in ((retry_delay, 1), (provider_interval, 0)):
        if isinstance(value, bool) or not math.isfinite(value) or not lower <= value <= 60:
            raise ValueError("invalid_recovery_timing")
    records: list[dict[str, Any]] = []
    retried: set[str] = set()
    stopped: dict[str, str] = {}
    last_call: dict[str, float] = {}

    def persist(record: dict[str, Any]) -> None:
        frozen = copy.deepcopy(record)
        on_record(frozen)  # Persistence failure must stop before another request.
        records.append(frozen)

    def attempt(target: batch.Target, enricher: object, *, retry: bool) -> dict[str, Any]:
        name = str(getattr(enricher, "name"))
        delay = max(0.0, last_call.get(name, -math.inf) + provider_interval - time.monotonic())
        if delay:
            time.sleep(delay)
        rows = batch.enrich_targets([target], [enricher], mode=mode, env=env)
        last_call[name] = time.monotonic()
        record = rows[0]
        record["recovery"] = {"retry": retry, "provider_interval_seconds": provider_interval,
                              "max_extra_calls_per_provider": 1}
        persist(record)
        return record

    for target in targets:
        for enricher in batch.pending_enrichers(target, enrichers, env, completed):
            name = str(getattr(enricher, "name"))
            if name in stopped:
                persist({"target": target.value, "kind": target.kind, "enrichment": {},
                         "source_status": {name: {"status": "skipped", "error_type": stopped[name]}},
                         "recovery": {"reason": "provider_stopped_after_bounded_recovery",
                                      "network_attempted": False}})
                continue
            record = attempt(target, enricher, retry=False)
            state = record.get("source_status", {}).get(name, {})
            error = state.get("error_type")
            if state.get("status") != "failed":
                continue
            if error not in TRANSIENT_ERRORS:
                # No loosening of the adapter's permanent-error breaker.
                continue
            # A DNS miss belongs to this target. Exhausting its recovery
            # allowance must not block independent targets of the provider.
            if error == "dns_resolution_failed" and name in retried:
                continue
            receipt = record.get("receipts", {}).get(name, {})
            remote_delay = receipt.get("retry_after_seconds", 0)
            if (type(remote_delay) not in (int, float) or not math.isfinite(remote_delay)
                    or remote_delay < 0 or remote_delay > 60 or name in retried):
                stopped[name] = error
                continue
            blocked = getattr(enricher, "_blocked_error", None)
            if blocked is not None and blocked not in TRANSIENT_ERRORS:
                stopped[name] = error
                continue
            retried.add(name)
            time.sleep(max(retry_delay, remote_delay))
            if blocked is not None:
                setattr(enricher, "_blocked_error", None)
            repeated = attempt(target, enricher, retry=True)
            state = repeated.get("source_status", {}).get(name, {})
            if (state.get("status") not in {"hit", "no_record"}
                    and state.get("error_type") != "dns_resolution_failed"):
                stopped[name] = str(state.get("error_type") or "recovery_failed")
    return records


# Raw adapter error codes map to bounded, display-safe categories only.
_GAP_CATEGORIES = {
    "rate_limited": "rate_limited_429",
    "local_rate_limit": "rate_limited_local",
    "timeout": "timeout",
    "dns_resolution_failed": "dns_failure",
    "auth_failed": "auth_or_permission",
    "unauthorized": "auth_or_permission",
    "forbidden": "auth_or_permission",
    "permission_denied": "auth_or_permission",
    "insufficient_credit": "credit_exhausted",
    "quota_exceeded": "credit_exhausted",
    "missing_credentials": "credentials_missing",
    "provider_stopped_after_bounded_recovery": "provider_stopped",
}
GAP_CATEGORY_NAMES = frozenset(_GAP_CATEGORIES.values()) | {"other"}
_GAP_STATUSES = frozenset({"failed", "skipped"})


def gap_category(error: object) -> str:
    return _GAP_CATEGORIES.get(error, "other") if isinstance(error, str) else "other"


def _final_states(records: Sequence[Mapping[str, Any]]) -> dict[tuple[str, str, str], Mapping[str, Any]]:
    """Last recorded state per (target, kind, provider); later records supersede earlier ones."""
    states: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    for record in records:
        statuses = record.get("source_status")
        if not isinstance(statuses, Mapping):
            continue
        for provider, state in statuses.items():
            if isinstance(state, Mapping):
                states[(str(record.get("target")), str(record.get("kind")), str(provider))] = state
    return states


def summarize_gaps(
    records: Sequence[Mapping[str, Any]], provider_names: Collection[str] | None = None,
) -> dict[str, int]:
    """Count explicit unresolved gaps (failed/skipped final states) by safe category.

    ``provider_names`` limits the count to the currently selected providers so
    historical providers in a shared ledger do not leak into this run's totals.
    """
    counts: dict[str, int] = {}
    for (_, _, provider), state in _final_states(records).items():
        if provider_names is not None and provider not in provider_names:
            continue
        status = state.get("status")
        if isinstance(status, str) and status in _GAP_STATUSES:
            category = gap_category(state.get("error_type"))
            counts[category] = counts.get(category, 0) + 1
    return dict(sorted(counts.items()))


def pair_units(enricher: object, kind: str) -> int:
    """Request units of one call; same formula as ``batch.estimate_budget``."""
    units = max(1, int(getattr(enricher, "request_budget", 1)))
    by_kind = getattr(enricher, "request_budget_by_kind", {}) or {}
    return max(1, int(by_kind.get(kind, units)))


_UNCHARGED_STATUSES = frozenset({"disabled", "not_applicable"})


def verify_spend_shape(records: Sequence[Mapping[str, Any]]) -> None:
    """Spend evidence needs scalar identity/status fields; anything else raises ReservationError.

    A record whose shape cannot be read safely might hide a charged call, so the
    ledger is treated as insufficient spend evidence rather than skipped.
    """
    for record in records:
        if not isinstance(record, Mapping):
            raise ReservationError("ledger_spend_unverified")
        if not isinstance(record.get("target"), str) or not isinstance(record.get("kind"), str):
            raise ReservationError("ledger_spend_unverified")
        statuses = record.get("source_status")
        if statuses is not None:
            if not isinstance(statuses, Mapping):
                raise ReservationError("ledger_spend_unverified")
            for provider, state in statuses.items():
                if (not isinstance(provider, str) or not isinstance(state, Mapping)
                        or not isinstance(state.get("status"), str)):
                    raise ReservationError("ledger_spend_unverified")
        meta = record.get("recovery")
        if meta is not None:
            if (not isinstance(meta, Mapping)
                    or not isinstance(meta.get("reservation_id", ""), str)
                    or not isinstance(meta.get("network_attempted", True), bool)):
                raise ReservationError("ledger_spend_unverified")


def consumed_units(
    records: Sequence[Mapping[str, Any]], targets: Sequence[batch.Target], enrichers: Sequence[object],
) -> dict[str, int]:
    """Upper bound of units already spent, derived only from the verified ledger.

    Every recorded provider state counts unless the record explicitly says no
    network call was attempted; caller-supplied counters are never consulted.
    """
    verify_spend_shape(records)
    keys = {(t.value, t.kind) for t in targets}
    by_name = {str(getattr(e, "name", "")): e for e in enrichers}
    used = dict.fromkeys(by_name, 0)
    for record in records:
        if not isinstance(record, Mapping):
            continue
        key = (record.get("target"), record.get("kind"))
        statuses = record.get("source_status")
        if key not in keys or not isinstance(statuses, Mapping):
            continue
        meta = record.get("recovery")
        if isinstance(meta, Mapping) and meta.get("network_attempted") is False:
            continue
        for provider, state in statuses.items():
            if (provider in by_name and isinstance(state, Mapping)
                    and state.get("status") not in _UNCHARGED_STATUSES):
                used[provider] += pair_units(by_name[provider], str(key[1]))
    return used


def select_recheck(
    records: Sequence[Mapping[str, Any]], targets: Sequence[batch.Target],
    enrichers: Sequence[object], budget: Mapping[str, int], *, max_targets: int | None = None,
) -> list[tuple[batch.Target, object]]:
    """Already-recorded failed/skipped pairs only, restricted to the original targets,
    original enrichers, the remaining per-provider request units and ``max_targets``
    distinct targets. Deterministic order."""
    by_key = {(t.value, t.kind): t for t in targets}
    by_name = {str(getattr(e, "name", "")): e for e in enrichers}
    remaining = {name: int(budget.get(name, 0)) for name in by_name}
    chosen: set[batch.Target] = set()
    selected: list[tuple[batch.Target, object]] = []
    for (value, kind, provider), state in sorted(_final_states(records).items()):
        status = state.get("status")
        if not isinstance(status, str) or status not in _GAP_STATUSES:
            continue
        target, enricher = by_key.get((value, kind)), by_name.get(provider)
        if target is None or enricher is None:
            continue
        cost = pair_units(enricher, kind)
        if remaining[provider] < cost:
            continue
        if max_targets is not None and target not in chosen and len(chosen) >= max_targets:
            continue
        remaining[provider] -= cost
        chosen.add(target)
        selected.append((target, enricher))
    return selected


def targeted_recheck(
    records: Sequence[Mapping[str, Any]], targets: Sequence[batch.Target],
    enrichers: Sequence[object], *, budget: Mapping[str, int], mode: str,
    env: Mapping[str, str], on_record: Callable[[dict[str, Any]], None],
    reserve: Callable[[batch.Target, object, int], str],
    user_confirmed: bool, max_targets: int | None = None,
) -> list[dict[str, Any]]:
    """One passive call per selected pair, only on explicit user request; never retried.

    ``reserve`` must durably debit the pair's units before its request; any
    exception aborts before that pair's I/O. Unused reservations stay debited.
    """
    if user_confirmed is not True:
        raise PermissionError("recheck_requires_explicit_user_request")
    if mode != "passive":
        raise ValueError("recheck_passive_only")
    out: list[dict[str, Any]] = []
    for target, enricher in select_recheck(records, targets, enrichers, budget, max_targets=max_targets):
        reservation_id = reserve(target, enricher, pair_units(enricher, target.kind))
        rows = batch.enrich_targets([target], [enricher], mode=mode, env=env)
        if not rows:  # Adapter no longer configured: nothing was sent; reservation stays debited.
            continue
        record = rows[0]
        record["recovery"] = {"recheck": True, "retry": False, "user_initiated": True,
                              "reservation_id": reservation_id}
        frozen = copy.deepcopy(record)
        on_record(frozen)
        out.append(frozen)
    return out


# Durable recheck reservations. The approved budget file is an unsigned local
# record: matching hashes prove local consistency only, never external authority.
RESERVATION_SCHEMA = "enrichment-recheck-reservation-1"
RESERVATION_JOURNAL_SCHEMA = "enrichment-recheck-journal-2"
NORMAL_RUN_SCHEMA = "enrichment-normal-run-1"
RESERVATIONS_NAME = "enrichment-recheck-reservations.ndjson"
RESERVATION_MAX_BYTES = 4 * 1024 * 1024
LOCK_NAME = "enrichment.lock"
LOCK_TIMEOUT_SECONDS = 30.0
_RESERVATION_KEYS = frozenset({"schema", "reservation_id", "case_id", "target_list_sha256", "budget_sha256",
                               "target", "kind", "provider", "units"})
_NORMAL_RUN_KEYS = frozenset({"schema", "event", "run_id", "case_id", "target_list_sha256", "budget_sha256"})


class ReservationError(ValueError):
    """Reservation ledger is partial, corrupt or bound to another scope."""


@contextmanager
def output_lock(directory: Path) -> Iterator[None]:
    """Serialize mutating batch and recheck runs of one output directory.

    Same convention as ``hunter_quota._lock``; the OS releases it on process death.
    Raises ``TimeoutError`` (an ``OSError``) when another invocation holds it.
    """
    with (directory / LOCK_NAME).open("a+b") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        if os.name == "nt":
            import msvcrt

            def acquire() -> None:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)

            def release() -> None:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            def acquire() -> None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            def release() -> None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
        while True:
            try:
                acquire()
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("enrichment_output_locked") from None
                time.sleep(0.05)
        try:
            yield
        finally:
            release()


def budget_binding(case_id: str, target_sha: str, budget_sha: str) -> dict[str, str]:
    """Scope every reservation to the case, target list and exact approved-budget bytes."""
    return {"case_id": case_id, "target_list_sha256": target_sha, "budget_sha256": budget_sha}


def _write_durable(fd: int, line: bytes) -> None:
    try:
        view = memoryview(line)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("reservation write made no progress")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def init_reservation_journal(path: Path, binding: Mapping[str, str]) -> None:
    """Create the journal with its scope header before any charge; never overwrites.

    The header is an unsigned local consistency check binding the journal to the
    case, target list and approved-budget bytes; it grants no authority.
    """
    line = json.dumps({"schema": RESERVATION_JOURNAL_SCHEMA, **binding},
                      ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
    _write_durable(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600),
                   line)


def load_reservations(
    path: Path, binding: Mapping[str, str], enrichers: Sequence[object],
) -> list[dict[str, Any]]:
    """Journal must exist with a matching header; missing, blank or uncertain raises (fail closed).

    Ordinary network-capable runs bracket their spend with ``begin``/``end`` events.
    Any begin without its matching end (interrupted before the spend ledger was
    persisted) leaves spend unaccounted for, so the whole journal stays unverified
    forever; later events never bless it.
    """
    try:
        raw = read_bytes_bounded(path, RESERVATION_MAX_BYTES)
    except FileNotFoundError as exc:
        raise ReservationError("reservation_journal_missing") from exc
    if not raw:
        raise ReservationError("reservation_journal_missing")
    if not raw.endswith(b"\n"):
        raise ReservationError("reservation_ledger_partial")
    lines = raw.splitlines()
    try:
        header = json.loads(lines[0])
    except ValueError as exc:
        raise ReservationError("reservation_journal_corrupt") from exc
    if (not isinstance(header, dict) or set(header) != {"schema", *binding}
            or header["schema"] != RESERVATION_JOURNAL_SCHEMA
            or any(header[key] != value for key, value in binding.items())):
        raise ReservationError("reservation_journal_unverified")
    names = {str(getattr(e, "name", "")) for e in enrichers}
    seen: set[str] = set()
    runs_seen: set[str] = set()
    open_run: str | None = None
    uncertain = False
    out: list[dict[str, Any]] = []
    for line in lines[1:]:
        try:
            item = json.loads(line)
        except ValueError as exc:
            raise ReservationError("reservation_ledger_corrupt") from exc
        if isinstance(item, dict) and item.get("schema") == NORMAL_RUN_SCHEMA:
            if (set(item) != _NORMAL_RUN_KEYS
                    or any(item[key] != value for key, value in binding.items())
                    or not isinstance(item["run_id"], str) or not item["run_id"]
                    or not isinstance(item["event"], str) or item["event"] not in {"begin", "end"}):
                raise ReservationError("reservation_ledger_unverified")
            if item["event"] == "begin":
                if open_run is not None or item["run_id"] in runs_seen:
                    uncertain = True
                open_run = item["run_id"]
                runs_seen.add(item["run_id"])
            elif open_run != item["run_id"]:
                uncertain = True
            else:
                open_run = None
            continue
        if (not isinstance(item, dict) or set(item) != _RESERVATION_KEYS
                or item["schema"] != RESERVATION_SCHEMA
                or any(item[key] != value for key, value in binding.items())
                or not isinstance(item["provider"], str) or item["provider"] not in names
                or type(item["units"]) is not int or item["units"] < 1
                or not isinstance(item["reservation_id"], str) or item["reservation_id"] in seen
                or not isinstance(item["target"], str) or not isinstance(item["kind"], str)):
            raise ReservationError("reservation_ledger_unverified")
        seen.add(item["reservation_id"])
        out.append(item)
    if uncertain or open_run is not None:
        raise ReservationError("normal_run_interrupted")
    return out


def append_normal_run_event(path: Path, binding: Mapping[str, str], event: str, run_id: str) -> None:
    """Durably append (fsync) a normal-run ``begin``/``end`` event; never creates the journal."""
    if event not in {"begin", "end"}:
        raise ValueError("normal_run_event_invalid")
    line = json.dumps({"schema": NORMAL_RUN_SCHEMA, "event": event, "run_id": run_id, **binding},
                      ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
    _write_durable(os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)), line)


def fsync_path(path: Path) -> None:
    """Flush an existing file's contents to stable storage; errors propagate.

    Uses a non-truncating writable descriptor because Windows ``os.fsync``
    rejects ``O_RDONLY`` descriptors with ``EBADF``.
    """
    fd = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def unsettled_units(
    reservations: Sequence[Mapping[str, Any]], records: Sequence[Mapping[str, Any]],
    enrichers: Sequence[object],
) -> dict[str, int]:
    """Reserved units not yet visible as a charged ledger record for the same pair.

    A reservation settles only when a record with its id, target, kind and a
    charged provider state exists (so ``consumed_units`` already counts it);
    otherwise its units stay debited, never released.
    """
    verify_spend_shape(records)
    by_name = {str(getattr(e, "name", "")): e for e in enrichers}
    settled: set[tuple[object, object, object, object]] = set()
    for record in records:
        meta = record.get("recovery") if isinstance(record, Mapping) else None
        statuses = record.get("source_status") if isinstance(record, Mapping) else None
        if not isinstance(meta, Mapping) or not isinstance(statuses, Mapping):
            continue
        for provider, state in statuses.items():
            if isinstance(state, Mapping) and state.get("status") not in _UNCHARGED_STATUSES:
                settled.add((meta.get("reservation_id"), record.get("target"), record.get("kind"), provider))
    out = dict.fromkeys(by_name, 0)
    for item in reservations:
        key = (item["reservation_id"], item["target"], item["kind"], item["provider"])
        if key not in settled:
            out[item["provider"]] += max(item["units"], pair_units(by_name[item["provider"]], item["kind"]))
    return out


def append_reservation(
    path: Path, binding: Mapping[str, str], target: batch.Target, enricher: object, units: int,
) -> str:
    """Durably append one reservation (fsync) and return its id; errors propagate."""
    reservation_id = uuid4().hex
    line = json.dumps({"schema": RESERVATION_SCHEMA, "reservation_id": reservation_id, **binding,
                       "target": target.value, "kind": target.kind,
                       "provider": str(getattr(enricher, "name", "")), "units": units},
                      ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
    _write_durable(os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0)), line)
    return reservation_id
