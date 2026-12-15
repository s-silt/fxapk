"""Read-only presence projection of producer-owned report receipts."""

import re
from collections.abc import Mapping
from typing import Any

from fxapk.core.appframework import FENCE_CONDITIONS, project_static_detection

QUALIFIERS = {
    "unity_metadata_parsed": "unity_il2cpp: validated derived_static receipt, status parsed",
    "unity_business": "unavailable: literal table inventory has no business category",
    "capacitor_parsed": "hybrid_container: parsed Capacitor marker",
    "cocos_parsed": "hybrid_container: parsed Cocos settings marker",
    "cocos_path_only": "hybrid_container: Cocos script container path only, not parsed",
    "verified_split": "main_dex_visibility.split_bundle: verifier receipt, common v2, one base",
    **{
        f"guard_{kind}": f"cloaking_fence: derived_static packaged_dex {kind} indicator, not a branch"
        for kind in FENCE_CONDITIONS
    },
    "public_config_firebase": "firebase: bounded nonempty project_id or database_url or storage_bucket",
    "public_config_candidate": "remote_config: positive count through signed int32 max, dex-strings scope",
}
STATIC_SLOTS = tuple(QUALIFIERS)
Presence = tuple[bool | None, ...]

_SHA = re.compile(r"[a-f0-9]{64}")
_SPLIT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def _row(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _sha(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and _SHA.fullmatch(value) is not None


def _verified_split(raw: object) -> bool:
    row = _row(raw)
    members = row.get("members")
    if (
        row.get("input_kind") not in ("apks", "xapk", "directory")
        or row.get("outer_metadata_used_for_identity") is not False
        or row.get("manifest_view") != "static_declarations_not_install_merge"
        or type(row.get("verified_min_sdk")) is not int or row["verified_min_sdk"] != 24
        or not _sha(row.get("verified_signer_sha256"))
        or row.get("common_signature_schemes") not in (["v2"], ["v2", "v3"])
        or not isinstance(members, list) or not 2 <= len(members) <= 32
    ):
        return False
    ids: set[str] = set()
    for raw_member in members:
        member = _row(raw_member)
        split_id = member.get("split_id")
        if (
            not isinstance(split_id, str) or len(split_id) > 128
            or (split_id and _SPLIT.fullmatch(split_id) is None)
            or split_id.casefold() in ids or not _sha(member.get("sha256"))
        ):
            return False
        ids.add(split_id.casefold())
    return "" in ids


def static_presence(meta: Mapping[str, Any]) -> Presence:
    projected = project_static_detection(
        meta.get("unity_il2cpp"), meta.get("hybrid_container"), meta.get("cloaking_fence"),
    )
    present: set[str] = set()
    if _row(projected.get("unity_il2cpp")).get("status") == "parsed":
        present.add("unity_metadata_parsed")
    for item in _row(projected.get("hybrid_container")).get("observations", ()):
        if item["framework"] in ("capacitor", "cocos") and item["status"] in ("parsed", "path_only"):
            present.add(f"{item['framework']}_{item['status']}")
    if _verified_split(_row(meta.get("main_dex_visibility")).get("split_bundle")):
        present.add("verified_split")
    fence = _row(projected.get("cloaking_fence"))
    for indicator in _row(fence.get("indicators_by_source")).get("packaged_dex", ()):
        present.add(f"guard_{indicator}")
    firebase = _row(meta.get("firebase"))
    for field in ("project_id", "database_url", "storage_bucket"):
        value = firebase.get(field)
        if isinstance(value, str) and 0 < len(value) <= 512 and value.strip() not in (
            "", "[REDACTED]", "<redacted>", "***",
        ):
            present.add("public_config_firebase")
    count = meta.get("remote_config_dex_candidate_count", meta.get("remote_config_candidate_count"))
    scope = meta.get("remote_config_source_scope")
    if (
        isinstance(scope, str)
        and (scope == "dex-strings" or "dex-strings" in scope.split("+"))
        and type(count) is int and 1 <= count <= 2**31 - 1
    ):
        present.add("public_config_candidate")
    return tuple(True if name in present else None for name in STATIC_SLOTS)


HERMES_QUALIFIER = "hermes_analysis: ok derived-hermes host-only, all members ok, no gaps"


def hermes_present(raw: object) -> bool:
    row = _row(raw)
    count, members = row.get("member_count"), row.get("inspected_members")
    return (
        row.get("status") == "ok" and row.get("reason") == ""
        and row.get("provenance") == "derived-hermes"
        and row.get("host_only") is True and row.get("runtime_observed") is False
        and row.get("closure_evidence") is False
        and row.get("coverage_gaps") == [] and row.get("skipped_members") == []
        and type(count) is int and 1 <= count <= 4 and isinstance(members, list)
        and len(members) == count
        and all(_row(m).get("status") == "ok" and "coverage_gap" in _row(m)
                and _row(m)["coverage_gap"] is None for m in members)
    )
