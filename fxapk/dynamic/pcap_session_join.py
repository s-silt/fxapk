"""Compare independent local capture summaries without attributing TLS clients."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import re

_DIGEST = re.compile(r"[0-9a-f]{64}")
_JA4 = re.compile(r"[tqd][a-z0-9]{2}[di][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}")
MAX_CAPTURES = 32
MAX_ENDPOINTS = 256
MAX_FINGERPRINTS = 32


@dataclass(frozen=True)
class CaptureOverlap:
    """Counts only. An observation in two captures is not an application identity."""

    status: str
    capture_count: int = 0
    shared_fingerprints: int = 0


def compare_capture_summaries(captures: object) -> CaptureOverlap:
    """Input: local capture SHA-256 -> pcap_ingest report summary, not raw packets.

    Caller supplies one entry per independently identified capture. Repeated
    endpoints within a capture add no votes. No endpoint or fingerprint is emitted.
    """
    if type(captures) is not dict or not 2 <= len(captures) <= MAX_CAPTURES:
        return CaptureOverlap("unavailable")
    votes: Counter[str] = Counter()
    for digest, summary in captures.items():
        if type(digest) is not str or len(digest) != 64 or not _DIGEST.fullmatch(digest):
            return CaptureOverlap("unavailable")
        if type(summary) is not dict or summary.get("parse_status") != "ok":
            return CaptureOverlap("unavailable")
        rows = summary.get("remote_endpoints")
        if type(rows) is not list or len(rows) > MAX_ENDPOINTS:
            return CaptureOverlap("unavailable")
        seen: set[str] = set()
        for row in rows:
            values = row.get("ja4") if type(row) is dict else None
            if type(values) is not list or len(values) > MAX_FINGERPRINTS:
                return CaptureOverlap("unavailable")
            for value in values:
                if type(value) is not str or len(value) != 36 or not _JA4.fullmatch(value):
                    return CaptureOverlap("unavailable")
                seen.add(value)
        votes.update(seen)
    return CaptureOverlap("review_only", len(captures), sum(v > 1 for v in votes.values()))
