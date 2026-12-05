"""Static inventory of exact packaged hybrid-container markers."""

from __future__ import annotations

import json
from collections import Counter
from typing import TYPE_CHECKING
from xml.parsers.expat import ExpatError

from fxapk.core.appframework import HYBRID_MARKERS as MARKERS
from fxapk.core.appframework import HYBRID_PATH_ONLY, STATIC_DERIVED_BASIS, read_static_markers
from fxapk.core.json_contract import reject_nonfinite_json_constant
from fxapk.core.models import AnalyzerResult
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.xmlutil import safe_fromstring

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

MAX_MARKER_BYTES = 128 * 1024


def _inspect(marker: str, raw: bytes) -> str:
    try:
        if marker == "cordova_config":
            if raw.startswith(b"\x03\x00\x08\x00"):
                return "unsupported_binary_xml"
            root = safe_fromstring(raw.decode("utf-8-sig"))
            prefix, _, tag = root.tag.rpartition(":")
            namespace = root.get(f"xmlns:{prefix}" if prefix else "xmlns")
            return "parsed" if tag == "widget" and namespace == "http://www.w3.org/ns/widgets" else "invalid"
        value = json.loads(raw.decode("utf-8-sig"), parse_constant=reject_nonfinite_json_constant)
    except (ValueError, ExpatError, RecursionError):
        return "invalid"
    if marker == "capacitor_plugins":
        valid = isinstance(value, list) and all(
            isinstance(item, dict) and isinstance(item.get("classpath"), str) for item in value
        )
    elif marker == "capacitor_config":
        valid = isinstance(value, dict) and any(
            isinstance(value.get(key), str) and value[key] for key in ("appId", "appName", "webDir")
        )
    else:
        valid = isinstance(value, dict) and isinstance(value.get("engineVersion"), str)
    return "parsed" if valid else "invalid"


class HybridContainerAnalyzer(BaseAnalyzer):
    name = "hybrid_container"
    requires = ["apk"]
    meta_key_categories = {"hybrid_container": "record"}
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: AnalysisContext) -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        targets = {path for _, path in MARKERS.values()}
        present = Counter(path for path in ctx.list_files() if path in targets)
        reads = read_static_markers(ctx, {
            path: MAX_MARKER_BYTES for marker, (_, path) in MARKERS.items()
            if present[path] == 1 and marker not in HYBRID_PATH_ONLY
        })
        observations: list[dict[str, str]] = []
        for marker, (framework, path) in MARKERS.items():
            if not present[path]:
                continue
            if present[path] != 1:
                status = "ambiguous"
            elif marker in HYBRID_PATH_ONLY:
                status = "path_only"
            else:
                raw, status = reads[path]
                if raw is not None:
                    status = _inspect(marker, raw)
            observations.append({"framework": framework, "marker": marker, "status": status})
        if observations:
            result.meta["hybrid_container"] = {
                "basis": STATIC_DERIVED_BASIS, "observations": observations,
            }
        return result
