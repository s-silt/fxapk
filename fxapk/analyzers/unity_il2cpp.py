"""Bounded IL2CPP literal-table inventory. Never exports literal bytes."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from fxapk.core.appframework import STATIC_DERIVED_BASIS, UNITY_HEADER_FLOORS, read_static_markers
from fxapk.core.appframework import UNITY_MAX_LITERAL_RECORDS as MAX_LITERAL_RECORDS
from fxapk.core.appframework import UNITY_MAX_METADATA_BYTES as MAX_METADATA_BYTES
from fxapk.core.models import AnalyzerResult
from fxapk.core.registry import BaseAnalyzer

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

METADATA_PATH = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
_MAGIC = 0xFAB11BAF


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


class UnityIL2CPPAnalyzer(BaseAnalyzer):
    name = "unity_il2cpp"
    requires = ["apk"]
    meta_key_categories = {"unity_il2cpp": "record"}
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
        result.meta["unity_il2cpp"] = {"basis": STATIC_DERIVED_BASIS, **summary}
        return result
