"""Optional CLI plugin for isolated offline Hermes bytecode inspection."""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

import typer

from fxapk.core.proctree import OwnedRun, run_owned
from fxapk.plugins.contracts import PLUGIN_API_VERSION

_DEFAULT_TIMEOUT = 30
_MAX_TIMEOUT = 300
_MAX_STDOUT_BYTES = 256 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_EXPECTED_KEYS = frozenset({"status", "coverage_gap", "endpoint_candidates"})
_ALLOWED_STATUSES = frozenset({"ok", "failed"})
_MAX_ENDPOINT_CANDIDATES = 512
_GAP_CODE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

app = typer.Typer(help="Isolated offline Hermes bytecode inspection.")


def _emit(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, ensure_ascii=False))


def _fail_payload(reason: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "coverage_gap": reason,
        "endpoint_candidates": [],
    }


def _is_sanitized_host(value: str) -> bool:
    if not value or not value.isascii() or len(value) > 253 or any(ch.isspace() for ch in value):
        return False
    if any(ch in value for ch in ("://", "/", "\\", "?", "#", "@", "%")):
        return False
    try:
        return value == str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if ":" in value or "." not in value or value != value.lower():
        return False
    labels = value.split(".")
    return all(_HOST_LABEL_RE.fullmatch(label) is not None for label in labels)


def _validate_coverage_gap(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, str):
        return _GAP_CODE_RE.fullmatch(value) is not None
    if isinstance(value, list):
        return all(isinstance(item, str) and _GAP_CODE_RE.fullmatch(item) is not None for item in value)
    return False


def _validate_child_payload(raw_stdout: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_stdout)
    except (ValueError, TypeError):
        return _fail_payload("worker_invalid_json")

    if not isinstance(parsed, dict) or set(parsed.keys()) != _EXPECTED_KEYS:
        return _fail_payload("worker_unexpected_shape")

    status = parsed["status"]
    coverage_gap = parsed["coverage_gap"]
    candidates = parsed["endpoint_candidates"]

    if not isinstance(status, str) or status not in _ALLOWED_STATUSES:
        return _fail_payload("worker_unexpected_shape")
    if not _validate_coverage_gap(coverage_gap):
        return _fail_payload("worker_unexpected_shape")
    if not isinstance(candidates, list) or len(candidates) > _MAX_ENDPOINT_CANDIDATES:
        return _fail_payload("worker_unexpected_shape")
    if status == "failed" and candidates:
        return _fail_payload("worker_unexpected_shape")

    sanitized_hosts: list[str] = []
    for item in candidates:
        if not isinstance(item, str) or not _is_sanitized_host(item):
            return _fail_payload("worker_unexpected_shape")
        sanitized_hosts.append(item)

    return {
        "status": status,
        "coverage_gap": coverage_gap,
        "endpoint_candidates": list(dict.fromkeys(sanitized_hosts)),
    }


def _evaluate_run(run: OwnedRun) -> dict[str, Any]:
    if run.timed_out:
        return _fail_payload("worker_timeout")
    if not run.ownership_complete or not run.termination_complete or run.forced_tree_kill:
        return _fail_payload("worker_ownership_unverified")
    if run.reason_codes:
        return _fail_payload("worker_output_unverified")
    if run.returncode != 0:
        return _fail_payload("worker_nonzero_exit")
    return _validate_child_payload(run.stdout)


def inspect_local(path: Path, *, timeout: int = _DEFAULT_TIMEOUT) -> dict[str, Any]:
    cmd = [sys.executable, "-I", "-m", "fxapk_hermes.worker", str(path)]
    run = run_owned(
        cmd,
        timeout=float(timeout),
        max_stdout_bytes=_MAX_STDOUT_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
    )
    return _evaluate_run(run)


@app.command("inspect")
def inspect_command(
    path: Path,
    timeout: int = typer.Option(_DEFAULT_TIMEOUT, "--timeout", min=1, max=_MAX_TIMEOUT),
) -> None:
    result = inspect_local(path, timeout=timeout)
    _emit(result)
    if result["status"] == "failed":
        raise typer.Exit(1)


class HermesPlugin:
    name = "hermes"
    api_version = PLUGIN_API_VERSION

    def register_cli(self, parent: Any) -> None:
        parent.add_typer(app, name="hermes")


def plugin_factory() -> HermesPlugin:
    return HermesPlugin()
