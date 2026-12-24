"""Bounded IL2CPP literal-table inventory plus bounded URL literal backfill.

The inventory receipt (``meta.unity_il2cpp``) never carries literal bytes. Literal backfill decodes
at most ``LITERAL_DECODE_MAX_BYTES`` / ``LITERAL_DECODE_MAX_RECORDS`` in table order and emits only
literals that are a single valid network URL as endpoints; counts go to ``meta.unity_il2cpp_literals``.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from fxapk.core.appframework import STATIC_DERIVED_BASIS, UNITY_HEADER_FLOORS, read_static_markers
from fxapk.core.appframework import UNITY_MAX_LITERAL_RECORDS as MAX_LITERAL_RECORDS
from fxapk.core.appframework import UNITY_MAX_METADATA_BYTES as MAX_METADATA_BYTES
from fxapk.analyzers._common import is_single_structured_url_candidate, is_valid_network_url
from fxapk.core.models import AnalyzerResult, Endpoint, Evidence
from fxapk.core.textutil import host_from_url, host_is_private
from fxapk.core.registry import BaseAnalyzer

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

METADATA_PATH = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
_MAGIC = 0xFAB11BAF
LITERAL_DECODE_MAX_BYTES = 8 * 1024 * 1024
LITERAL_DECODE_MAX_RECORDS = 100_000
_MAX_URL_ENDPOINTS = 2_000


def inspect_literal_table(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_METADATA_BYTES:
        return {"status": "over_budget"}
    if len(raw) < 8:
        return {"status": "invalid"}
    magic, version = struct.unpack_from("<II", raw)
    if magic != _MAGIC:
        return {"status": "invalid"}
    header_floor = UNITY_HEADER_FLOORS.get(version)
    if header_floor is None:
        return {"status": "unsupported_version"}
    if len(raw) < header_floor:
        return {"status": "invalid"}
    table, table_bytes, data, data_bytes = struct.unpack_from("<IIII", raw, 8)
    if (
        table_bytes % 8 or not header_floor <= table <= table + table_bytes <= data
        or data + data_bytes > len(raw)
    ):
        return {"status": "invalid"}
    count = table_bytes // 8
    if count > MAX_LITERAL_RECORDS:
        return {"status": "over_budget"}
    for offset in range(table, table + table_bytes, 8):
        length, index = struct.unpack_from("<II", raw, offset)
        if index + length > data_bytes:
            return {"status": "invalid"}
    return {
        "status": "parsed",
        "version": version,
        "literal_count": count,
        "literal_data_bytes": data_bytes,
    }


def extract_url_literals(raw: bytes) -> tuple[list[tuple[int, str]], dict[str, Any]]:
    """Decode bounded literals of an already-validated table; return ``(index, url)`` pairs and counts."""
    table, table_bytes, data, _data_bytes = struct.unpack_from("<IIII", raw, 8)
    urls: list[tuple[int, str]] = []
    seen: set[str] = set()
    decoded = decoded_bytes = undecodable = 0
    truncated = False
    for index, offset in enumerate(range(table, table + table_bytes, 8)):
        length, start = struct.unpack_from("<II", raw, offset)
        if decoded >= LITERAL_DECODE_MAX_RECORDS or decoded_bytes + length > LITERAL_DECODE_MAX_BYTES:
            truncated = True
            break
        decoded += 1
        decoded_bytes += length
        try:
            text = raw[data + start:data + start + length].decode("utf-8")
        except UnicodeDecodeError:
            undecodable += 1
            continue
        if text in seen or not is_single_structured_url_candidate(text) or not is_valid_network_url(text):
            continue
        if len(urls) >= _MAX_URL_ENDPOINTS:
            truncated = True
            break
        seen.add(text)
        urls.append((index, text.strip()))
    return urls, {
        "basis": STATIC_DERIVED_BASIS,
        "decoded_literals": decoded,
        "decoded_bytes": decoded_bytes,
        "undecodable_literals": undecodable,
        "url_literals": len(urls),
        "truncated": truncated,
    }


class UnityIL2CPPAnalyzer(BaseAnalyzer):
    name = "unity_il2cpp"
    requires = ["apk"]
    meta_key_categories = {"unity_il2cpp": "record", "unity_il2cpp_literals": "record"}
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: AnalysisContext) -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        occurrences = ctx.list_files().count(METADATA_PATH)
        if not occurrences:
            return result
        if occurrences != 1:
            summary = {"status": "ambiguous"}
        else:
            raw, status = read_static_markers(ctx, {METADATA_PATH: MAX_METADATA_BYTES})[METADATA_PATH]
            summary = {"status": status} if raw is None else inspect_literal_table(raw)
            if raw is not None and summary["status"] == "parsed":
                urls, counts = extract_url_literals(raw)
                result.meta["unity_il2cpp_literals"] = counts
                for index, url in urls:
                    host = host_from_url(url)
                    result.endpoints.append(Endpoint(
                        value=url, kind="url",
                        is_cleartext=url.lower().startswith(("http://", "ws://")),
                        is_private=host_is_private(host),
                        evidences=[Evidence(source="native", location=f"{METADATA_PATH}#literal{index}",
                                            snippet="il2cpp string literal")],
                    ))
        result.meta["unity_il2cpp"] = {"basis": STATIC_DERIVED_BASIS, **summary}
        return result
