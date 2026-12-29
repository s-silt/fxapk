"""Offline configuration review of an already verified package snapshot."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from fxapk.core.proctree import run_owned
from fxapk.core.bounded_io import has_unsafe_link_in_chain
from .model import Row, unsupported_memory_limit


def _failure(code: str) -> Row:
    return {
        "schema": "upload-config/1",
        "status": "failed",
        "targets": [],
        "gaps": [code],
        "unique_ips": [],
    }


def inspect(
    path: Path,
    expected: str,
    platform: str,
    package_name: str,
    *,
    peer: Path | None = None,
    trace: Path | None = None,
    vdex: Path | None = None,
) -> Row:
    """Only return bounded, declarative local evidence; do not feed third-party enrichment."""
    if (
        not isinstance(expected, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected)
        or platform not in ("ios", "android")
        or not path.is_file()
    ):
        return _failure("unsupported_or_unbound_sample")
    if vdex and not trace:
        return _failure("trace_required")
    if trace and platform != "android":
        return _failure("android_trace_only")
    if trace and (
        not isinstance(package_name, str) or not re.fullmatch(r"[\w.$-]{1,256}", package_name)
    ):
        return _failure("invalid_package_identity")
    try:
        if any(has_unsafe_link_in_chain(p) for p in (path, peer, trace, vdex) if p is not None):
            return _failure("unsafe_input_path")
    except (OSError, ValueError, RuntimeError):
        return _failure("unavailable_input_path")
    env = {
        k: os.environ[k]
        for k in ("SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "PATH", "PATHEXT")
        if k in os.environ
    }
    if platform == "ios":
        from fxapk.core.unicorn_runtime import configure_worker_env

        configure_worker_env(env)
    boot = (
        "import sys; sys.path.insert(0,sys.argv.pop(1)); "
        "from fxapk.core.upload_config.package import main; main()"
    )
    cmd = [
        sys.executable,
        "-I",
        "-B",
        "-c",
        boot,
        str(Path(__file__).resolve().parents[3]),
        str(path.absolute()),
        expected,
        platform,
        *[str(v.absolute()) if v else "" for v in (peer, trace, vdex)],
        package_name if trace else "",
    ]
    try:
        job = run_owned(
            cmd,
            timeout=85,
            memory_bytes=3 * 1024**3,
            env=env,
            max_stdout_bytes=1 << 20,
            max_stderr_bytes=8192,
        )
    except (OSError, ValueError, RuntimeError):
        return _failure("worker_unavailable")
    if job.timed_out:
        return _failure("review_timeout")
    if job.returncode is None and job.reason_codes == ("memory_limit_unavailable",):
        return unsupported_memory_limit()
    if (
        job.reason_codes
        or job.returncode != 0
        or not job.memory_limit_enforced
        or job.forced_tree_kill
        or not (job.ownership_complete and job.termination_complete)
    ):
        return _failure("worker_incomplete")
    try:
        obj = json.loads(job.stdout)
        if obj["status"] == "failed":
            return _failure(obj["gaps"][0])
        if (
            obj["sample_sha256"] == expected
            and obj["platform"] == platform
            and obj["schema"] == "upload-config/1"
            and obj["network_access"] is False
            and isinstance(obj["targets"], list)
            and obj["status"] in ("hit", "no_match", "partial")
        ):
            return obj
    except (ValueError, KeyError, TypeError, IndexError):
        return _failure("malformed_worker_receipt")
    return _failure("invalid_worker_receipt")
