"""Read a saved session using the explicitly selected mitmproxy environment."""

from __future__ import annotations

import base64
import importlib
import json
import logging
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

_RAW_LIMIT = 1024 * 1024


def _emit(path: Path) -> None:
    io = importlib.import_module(".io", package="mitmproxy")
    http = importlib.import_module(".http", package="mitmproxy")
    count = truncated = 0

    def body(message: Any) -> tuple[str, str] | None:
        nonlocal truncated
        if message is None:
            return None
        data = message.raw_content or b""
        if len(data) > _RAW_LIMIT:
            truncated += 1
        return message.headers.get("content-encoding", ""), base64.b64encode(data[:_RAW_LIMIT]).decode("ascii")

    with path.open("rb") as stream:
        for flow in io.FlowReader(stream).stream():
            if not isinstance(flow, http.HTTPFlow):
                continue
            req, server = flow.request, flow.server_conn
            row = [
                flow.id, req.pretty_url, req.pretty_host, req.scheme, req.timestamp_start,
                server.peername, server.transport_protocol, body(req), body(flow.response),
            ]
            print(json.dumps(row, allow_nan=False))
            count += 1
    print(json.dumps({"http_flows": count, "truncated": truncated}))


def _decode(row: list[Any]) -> SimpleNamespace:
    flow_id, url, host, scheme, timestamp, peer, transport, request, response = row
    if not all(isinstance(x, str) for x in (flow_id, url, host, scheme, transport)):
        raise ValueError("invalid HTTP metadata")

    def message(parts: list[str]) -> SimpleNamespace:
        encoding, data = parts
        return SimpleNamespace(
            headers={"content-encoding": encoding}, raw_content=base64.b64decode(data, validate=True),
        )

    req = message(request)
    req.pretty_url, req.pretty_host, req.scheme, req.timestamp_start = url, host, scheme, timestamp
    return SimpleNamespace(
        id=flow_id, request=req, response=message(response) if response is not None else None,
        server_conn=SimpleNamespace(peername=peer, transport_protocol=transport),
    )


def read_session(reader: str, path: Path, consume: Callable[[object], None]) -> dict[str, Any]:
    from fxapk.core import proctree

    if not reader or not path.is_file():
        return {
            "status": "unavailable", "returncode": None, "http_flows": 0,
            "reason_codes": ["reader_unavailable" if not reader else "missing_session"],
        }
    proc = proctree.run_owned(
        [reader, "-I", "-B", str(Path(__file__).absolute()), str(path.absolute())],
        timeout=60, max_stdout_bytes=64 * 1024 * 1024, max_stderr_bytes=16384,
        memory_bytes=1024**3 if sys.platform in ("win32", "linux") else None,
    )
    reasons = list(proc.reason_codes)
    if proc.timed_out:
        reasons.append("reader_timeout")
    if proc.returncode != 0:
        reasons.append("reader_failed")
    if not proc.ownership_complete or not proc.termination_complete or proc.forced_tree_kill:
        reasons.append("process_incomplete")
    count = truncated = 0
    complete = False
    try:
        for line in proc.stdout.splitlines():
            row = json.loads(line)
            if complete:
                raise ValueError("unexpected trailing output")
            if isinstance(row, dict):
                if type(row.get("http_flows")) is not int or row["http_flows"] != count:
                    raise ValueError("inconsistent flow count")
                if type(row.get("truncated")) is not int or row["truncated"] < 0:
                    raise ValueError("invalid truncation count")
                truncated = row["truncated"]
                complete = True
            elif isinstance(row, list):
                consume(_decode(row))
                count += 1
            else:
                raise ValueError("invalid record")
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        logging.getLogger(__name__).warning("Invalid mitmproxy record (%s)", type(exc).__name__)
        reasons.append("invalid_record")
    if not complete:
        reasons.append("incomplete_output")
    if truncated:
        reasons.append("body_limit")
    status = "ok" if count else "empty"
    if reasons:
        status = "partial" if count else "failed"
    return {
        "status": status, "http_flows": count, "truncated": truncated,
        "returncode": proc.returncode, "reason_codes": sorted(set(reasons)),
    }


if __name__ == "__main__":
    _emit(Path(sys.argv[1]))
