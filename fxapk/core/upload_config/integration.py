"""Shared gates for a verified mobile snapshot and derived forensic findings."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fxapk.core import infra
from fxapk.core.models import (
    AnalysisConfig,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    Severity,
    endpoint_value_matches_kind,
)
from fxapk.core.sample_intake import detect_sample_kind
from fxapk.core.textutil import host_is_private

from . import inspect, _failure
from .model import Row
from .resources import interesting

FINDING_ID = "UPLOAD_CONFIG_CANDIDATE"
UPLOAD_CONFIG_EVIDENCE_SOURCE = "upload-config"


def run(ctx: Any, config: AnalysisConfig, platform: str, expected: object) -> Row | None:
    """Only the coordinator gets to attach external observations, never the package."""
    mode = config.upload_config
    paths = (config.upload_peer, config.upload_trace, config.upload_vdex)
    if any(v is not None for v in paths) and mode is not True:
        return _failure("explicit_review_required")
    if mode is False:
        return None
    if mode is not None and mode is not True:
        return _failure("invalid_review_mode")
    if any(v is not None and (not isinstance(v, str) or not v) for v in paths):
        return _failure("invalid_review_path")
    source = getattr(ctx, "apk_path", "")
    main = getattr(ctx, "main_dex_report", None)
    if (
        platform not in ("android", "ios")
        or not isinstance(source, (str, Path))
        or not source
        or not isinstance(expected, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected)
        or isinstance(main, dict)
        and any(k in main for k in ("split_bundle", "directory_bundle"))
    ):
        return _failure("unsupported_or_unbound_sample") if mode else None
    path = Path(source)
    if mode is None:
        # Do not infer a wallet from a package name. Auto runs for relevant file types
        # only. The isolated worker always re-reads the original and checks its SHA.
        if path.suffix.lower() not in (".apk", ".ipa"):
            return None
        try:
            names = ctx.list_files()
            if not any(
                n.endswith((".so", ".dylib"))
                or (
                    n not in ("AndroidManifest.xml", "classes.dex")
                    and n.rsplit("/", 1)[-1] != "Info.plist"
                    and interesting(n)
                )
                for n in names
                if isinstance(n, str)
            ):
                return None
        except (AttributeError, TypeError, OSError, ValueError):
            return _failure("snapshot_inventory_unavailable")
    try:
        kind = detect_sample_kind(path)
    except (ValueError, OSError):
        return _failure("package_identity_unavailable")
    if kind != {"android": "android_apk", "ios": "ios_ipa"}[platform]:
        return _failure("unsupported_package") if mode else None
    return inspect(
        path,
        expected,
        platform,
        ctx.package_name or "",
        peer=Path(config.upload_peer) if config.upload_peer else None,
        trace=Path(config.upload_trace) if config.upload_trace else None,
        vdex=Path(config.upload_vdex) if config.upload_vdex else None,
    )


def endpoints(data: Row) -> list[Endpoint]:
    """Project verified upload-config targets into static Endpoints for enrichment and leads."""
    if data.get("status") not in ("hit", "partial"):
        return []
    targets = data.get("targets")
    if not isinstance(targets, list):
        return []
    sample_sha256 = data.get("sample_sha256")
    sample_digest = sample_sha256 if isinstance(sample_sha256, str) else ""
    emitted: list[Endpoint] = []
    for index, row in enumerate(targets):
        if not isinstance(row, dict):
            continue
        raw_url = row.get("url") if isinstance(row.get("url"), str) and row.get("url") else None
        raw_ip = row.get("ip") if isinstance(row.get("ip"), str) and row.get("ip") else None
        raw_host = raw_ip or (row.get("host") if isinstance(row.get("host"), str) else "")
        if not raw_host:
            continue
        host_kind = "ip" if raw_ip else "domain"
        host_val = raw_host if host_kind == "ip" else raw_host.lower()
        if not endpoint_value_matches_kind(host_val, host_kind):
            continue
        is_priv = host_is_private(host_val)
        raw_member = row.get("member")
        member = raw_member if isinstance(raw_member, str) else ""
        raw_role = row.get("role")
        role = raw_role if isinstance(raw_role, str) and raw_role else "upload"
        raw_origin = row.get("source")
        origin = raw_origin if isinstance(raw_origin, str) and raw_origin else "config"
        has_request_ref = bool(row.get("request_reference"))
        url_redacted = row.get("redacted") is True
        tier = infra.domain_source_tier(member, len(raw_url or host_val))
        provenance: dict[str, Any] = {
            "producer": "upload_config",
            "upload_source": origin,
            "role": role,
        }
        if origin == "initializer":
            provenance["request_reference_resolved"] = has_request_ref
        if url_redacted:
            provenance["url_redacted"] = True
        if sample_digest:
            provenance["sample_sha256"] = sample_digest
        member_sha256 = row.get("member_sha256")
        if isinstance(member_sha256, str) and member_sha256:
            provenance["member_sha256"] = member_sha256
        locator: dict[str, Any] = {"json_pointer": f"/meta/upload_config/targets/{index}"}
        if member:
            locator["member"] = member
        evidence = Evidence(
            source=UPLOAD_CONFIG_EVIDENCE_SOURCE,
            location=member or f"meta.upload_config.targets[{index}]",
            snippet=f"upload_config({role}/{origin}): {raw_url or host_val}"[:200],
            provenance=provenance,
            locator=locator,
            structure_status="parsed",
            reference_status=(
                "resolved"
                if origin == "config" or (origin == "initializer" and has_request_ref)
                else "referenced"
            ),
            reachability="unknown",
        )
        if raw_url and not url_redacted:
            emitted.append(
                Endpoint(
                    value=raw_url,
                    kind="url",
                    is_cleartext=raw_url.startswith("http://"),
                    is_private=is_priv,
                    evidences=[evidence],
                    enrichment={"tier": tier},
                )
            )
        emitted.append(
            Endpoint(
                value=host_val,
                kind=host_kind,
                is_private=is_priv,
                evidences=[evidence],
                enrichment={"tier": tier},
            )
        )
    return emitted


def finding(data: Row) -> Finding | None:
    """Create a low-confidence candidate finding for wallet-related upload targets."""
    selected = [
        (i, q)
        for i, q in enumerate(data["targets"])
        if q["role"] in ("mnemonic", "private_key", "wallet_candidate")
    ]
    if not selected:
        return None
    refs = []
    for i, row in selected[:12]:
        refs.append(
            Evidence(
                source="resource" if row["source"] == "config" else "derived-native",
                location=f"meta.upload_config.targets[{i}]",
                snippet=f"{row['role']} / {row['source']}",
                reachability="unknown",
            )
        )
    return Finding(
        id=FINDING_ID,
        title="钱包相关上传地址候选",
        category="upload_config",
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        analyzer="upload_config",
        description=f"在 {len(selected)} 处发现与钱包字段相关的地址线索。原件位置和证据范围见上传地址配置核查。",
        recommendation="核对请求引用和独立采集的日志。配置与连接尝试均不能证明上传正文或送达。",
        evidences=refs,
    )
