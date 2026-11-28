"""Isolated offline reader entry point for Hermes bytecode string tables."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import sys
from typing import Any
from urllib.parse import urlsplit

from .hbc import HbcError, extract_strings

MAX_INPUT_BYTES = 64 << 20
_READ_CHUNK_BYTES = 1 << 20
MAX_ENDPOINT_CANDIDATES = 512

_GAP_CODE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_URL_CANDIDATE_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>`{}|\\^]+")
_TRAILING_PUNCT = ".,;:!?)"


class _InputError(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def _sanitize_gap_code(reason: str, default: str) -> str:
    if isinstance(reason, str) and _GAP_CODE_RE.fullmatch(reason) is not None:
        return reason
    return default


def _fail_payload(reason: str) -> dict[str, Any]:
    return {
        "status": "failed",
        "coverage_gap": _sanitize_gap_code(reason, "worker_failed"),
        "endpoint_candidates": [],
    }


def _is_unc_path(path: str) -> bool:
    return path.startswith(("\\\\", "//"))


def _is_reparse_point(st: os.stat_result) -> bool:
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_attr)


def _read_regular_file(path: str, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    if not path or "\x00" in path:
        raise _InputError("invalid_arguments")
    if _is_unc_path(path):
        raise _InputError("input_unc_rejected")

    try:
        st = os.lstat(path)
    except OSError as exc:
        raise _InputError("input_read_error") from exc

    if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st) or not stat.S_ISREG(st.st_mode):
        raise _InputError("input_not_regular")
    if st.st_size > max_bytes:
        raise _InputError("input_too_large")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _InputError("input_read_error") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise _InputError("input_not_regular")
        if st.st_ino and fst.st_ino and not os.path.samestat(st, fst):
            raise _InputError("input_not_regular")
        if fst.st_size > max_bytes:
            raise _InputError("input_too_large")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _InputError("input_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise _InputError("input_read_error") from exc
    finally:
        os.close(fd)


def _normalize_host(raw_host: str) -> str | None:
    if not raw_host:
        return None
    host = raw_host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return None
    if any(ch in host for ch in ("://", "/", "\\", "?", "#", "@", "%")):
        return None

    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass

    if ":" in host or "." not in host:
        return None
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if len(host) > 253:
            return None

    labels = host.split(".")
    if not all(_HOST_LABEL_RE.fullmatch(label) is not None for label in labels):
        return None
    return host


def _extract_endpoint_candidates(strings: tuple[str, ...]) -> tuple[list[str], bool]:
    seen: set[str] = set()
    hosts: list[str] = []
    for text in strings:
        if "://" not in text:
            continue
        for match in _URL_CANDIDATE_RE.finditer(text):
            candidate = match.group(0).rstrip(_TRAILING_PUNCT)
            try:
                parsed = urlsplit(candidate)
            except ValueError:
                continue
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                continue
            if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
                continue
            try:
                _ = parsed.port
            except ValueError:
                continue
            if parsed.hostname is None:
                continue
            host = _normalize_host(parsed.hostname)
            if host is None or host in seen:
                continue
            if len(hosts) >= MAX_ENDPOINT_CANDIDATES:
                return hosts, True
            seen.add(host)
            hosts.append(host)
    return hosts, False


def inspect_file(path: str, *, max_bytes: int = MAX_INPUT_BYTES) -> dict[str, Any]:
    try:
        data = _read_regular_file(path, max_bytes=max_bytes)
        strings = extract_strings(data)
    except _InputError as exc:
        return _fail_payload(exc.reason)
    except HbcError as exc:
        return _fail_payload(_sanitize_gap_code(exc.reason, "hbc_invalid"))

    hosts, truncated = _extract_endpoint_candidates(strings)
    return {
        "status": "ok",
        "coverage_gap": "endpoint_candidates_truncated" if truncated else None,
        "endpoint_candidates": hosts,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        payload = _fail_payload("invalid_arguments")
    else:
        payload = inspect_file(args[0])
    sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
