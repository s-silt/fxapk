"""Report-local pointers to validated, non-secret static framework receipts."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TypedDict

from fxapk.core.appframework import HYBRID_MARKERS, project_static_detection


class StaticFrameworkReceipt(TypedDict):
    framework: str
    receipt_pointer: str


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
