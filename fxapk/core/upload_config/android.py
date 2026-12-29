"""Bounded APK checks. A native string neighbourhood is never runtime evidence."""

from __future__ import annotations

import re
import struct
from .model import Row, add, gap, role, sha

_URL = re.compile(rb"""https?://[^\s\x00-\x1f<>"'\\]{2,2049}""", re.I)
_SEND = re.compile(rb"(?<![A-Za-z0-9])(?:POST|PUT|setRequestMethod|HttpPost)(?![A-Za-z0-9])")
_BODY = re.compile(
    rb"(?<![A-Za-z0-9])(?:getOutputStream|setHTTPBody|postBody|RequestBody|"
    rb"CURLOPT_POSTFIELDS|DataOutputStream)(?![A-Za-z0-9])"
)
_MARKER = re.compile(rb"(?:^|[\x00\s])([a-zA-Z_$][a-zA-Z0-9_$]{2,63})(?=\x00)")
_DEX_TOKEN = re.compile(rb"(?i)(?:up|send|submit|post|report|collect)")
_LIMIT = 4096


def native(result: Row, member: str, data: bytes) -> None:
    if not data.startswith(b"\x7fELF"):
        return
    digest = sha(data)
    for i, found in enumerate(_URL.finditer(data)):
        if i >= _LIMIT:
            gap(result, "native_url_limit")
            return
        if len(found[0]) > 2048:
            continue
        begin = max(0, found.start() - 2048)
        window = data[begin : found.end() + 2048]
        # Address text must not supply its own request or wallet markers.
        context = data[begin : found.start()] + b"\0" + data[found.end() : found.end() + 2048]
        if not _SEND.search(context) or not _BODY.search(context):
            continue
        signals: dict[str, list[str]] = {}
        for hit in _MARKER.finditer(context):
            token = hit[1].decode("ascii")
            kind = role(token)
            if kind in ("mnemonic", "private_key") and len(token) <= 32:
                signals.setdefault(kind, []).append(token)
        if not signals:
            continue
        if sum(1 for _ in _URL.finditer(window)) != 1:
            gap(result, "ambiguous_native_url_window")
            continue
        try:
            value = found[0].decode("ascii")
        except UnicodeError:
            gap(result, "non_ascii_native_candidate")
            continue
        add(
            result,
            value,
            "wallet_candidate",
            "native_window",
            member,
            digest,
            offset=found.start(),
            window_start=begin,
            window_size=len(window),
            window_sha256=sha(window),
            markers={k: sorted(set(v))[:10] for k, v in signals.items()},
        )


def dex_header(data: bytes, at: int = 0) -> tuple[str, tuple[int, ...]]:
    if at + 112 > len(data) or struct.unpack_from("<I", data, at + 40)[0] != 0x12345678:
        raise ValueError("bad_dex_header")
    return data[at + 12 : at + 32].hex(), struct.unpack_from("<I4xI4xI4xI4xI4xI", data, at + 56)


def _uleb(data: bytes, p: int) -> tuple[int, int]:
    val = 0
    for shift in range(0, 35, 7):
        b = data[p]
        p += 1
        val |= (b & 127) << shift
        if b < 128:
            return val, p
    raise ValueError("malformed_uleb")


def dex(result: Row, member: str, data: bytes) -> None:
    """Resolve the declaring type of relevant DEX method IDs, without executing code."""
    try:
        sig, counts = dex_header(data)
        strings, types, _, _, methods, classes = counts
        row: Row = {
            "member": member,
            "sha256": sha(data),
            "signature": sig,
            "counts": list(counts),
            "methods": [],
        }
        if not re.fullmatch(rb"dex\n0[0-9]{2}\0", data[:8]) or struct.unpack_from("<I", data, 32)[
            0
        ] != len(data):
            raise ValueError()
        sp, tp, mp, cp = [struct.unpack_from("<I", data, p)[0] for p in (60, 68, 92, 100)]
        if methods > 65536 or types > 65536 or strings > 500000 or classes > 65536:
            raise ValueError()

        def string(index: int) -> bytes:
            if index >= strings:
                raise ValueError()
            start = struct.unpack_from("<I", data, sp + 4 * index)[0]
            _, at = _uleb(data, start)
            end = data.find(b"\0", at, at + 256)
            return b"" if end < 0 else data[at:end]

        # Work only on methods with an actual local class definition.
        local = {struct.unpack_from("<I", data, cp + j * 32)[0] for j in range(classes)}
        for i in range(methods):
            typ, _, name_idx = struct.unpack_from("<HHI", data, mp + 8 * i)
            if typ not in local or typ >= types:
                continue
            token = string(name_idx)
            if not _DEX_TOKEN.search(token) or not re.fullmatch(
                rb"[A-Za-z_$][A-Za-z0-9_$]{2,47}", token
            ):
                continue
            kind = role(token.decode())
            if kind not in ("mnemonic", "private_key"):
                continue
            desc = string(struct.unpack_from("<I", data, tp + typ * 4)[0])
            if not re.fullmatch(rb"L[\w$/]{1,180};", desc):
                continue
            if len(row["methods"]) >= 48:
                gap(result, "dex_method_limit")
                break
            row["methods"].append(
                {
                    "owner": desc[1:-1].decode().replace("/", "."),
                    "name": token.decode(),
                    "role": kind,
                    "method_id": i,
                }
            )
        result["dex"].append(row)
    except (IndexError, struct.error, ValueError):
        gap(result, "bad_dex_table")
