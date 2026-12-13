"""Report-local pointers to validated, non-secret static framework receipts."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TypedDict

from fxapk.core.appframework import HYBRID_MARKERS, project_static_detection


class StaticFrameworkReceipt(TypedDict):
    framework: str
    receipt_pointer: str


def record_framework_decode_provenance(
    meta: Mapping[str, object],
    framework: str,
    json_pointers: Sequence[str],
) -> list[dict[str, str]]:
    """Build a deduplicated decode-provenance pointer list without mutating ``meta``.

    Only report-local ``/meta/...`` pointers are admitted; callers write the
    returned list to ``meta["decode_provenance"]`` under their own contract.
    """
    records: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    existing = meta.get("decode_provenance")
    if isinstance(existing, list):
        for item in existing:
            if not isinstance(item, Mapping):
                continue
            fw = item.get("framework")
            ptr = item.get("json_pointer")
            if isinstance(fw, str) and fw and isinstance(ptr, str) and ptr.startswith("/meta/"):
                key = (fw, ptr)
                if key not in seen:
                    seen.add(key)
                    records.append({"framework": fw, "json_pointer": ptr})

    if isinstance(framework, str) and framework:
        for ptr in json_pointers:
            if not isinstance(ptr, str) or not ptr.startswith("/meta/"):
                continue
            key = (framework, ptr)
            if key not in seen:
                seen.add(key)
                records.append({"framework": framework, "json_pointer": ptr})
    return records


def project_static_framework_receipts(meta: Mapping[str, object]) -> list[StaticFrameworkReceipt]:
    """Project only successful closed-shape records already present in the report.

    The caller verifies report identity/integrity. A pointer is navigation,
    not new evidence of attribution, decoded content or runtime behavior.
    """
    validated = project_static_detection(meta.get("unity_il2cpp"), meta.get("hybrid_container"), None)
    receipts: list[StaticFrameworkReceipt] = []
    unity = validated.get("unity_il2cpp")
    if isinstance(unity, dict) and unity.get("status") == "parsed":
        receipts.append({"framework": "unity_il2cpp", "receipt_pointer": "/meta/unity_il2cpp"})

    hybrid = validated.get("hybrid_container")
    if isinstance(hybrid, dict):
        for index, row in enumerate(hybrid["observations"]):
            if row["status"] == "parsed":
                # Framework vocabulary is local and the index comes from the
                # exact original, validated array, not from report-supplied pointers.
                framework = HYBRID_MARKERS[row["marker"]][0]
                receipts.append({
                    "framework": framework,
                    "receipt_pointer": f"/meta/hybrid_container/observations/{index}",
                })
    return receipts
